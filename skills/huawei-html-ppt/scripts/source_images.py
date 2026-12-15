"""Embed local source figures with metadata stripped; never fetch remote material."""
from copy import deepcopy
from pathlib import Path
import base64
import hashlib
import html
import re
import struct


PNG_SIGNATURE = b'\x89PNG\r\n\x1a\n'
PNG_SAFE_CHUNKS = {
    b'IHDR', b'PLTE', b'tRNS', b'IDAT', b'IEND',
    b'pHYs', b'gAMA', b'cHRM', b'sRGB', b'bKGD',
    b'acTL', b'fcTL', b'fdAT',
}
LOCAL_ABS_PATH_RE = re.compile(
    r'^(?:[A-Za-z]:[\\/]|\\\\|/(?:Users|home|root|tmp|var|etc|mnt|opt|srv|private)/)'
)


def _strip_png_metadata(data):
    if not data.startswith(PNG_SIGNATURE):
        return data
    out = bytearray(PNG_SIGNATURE)
    pos = len(PNG_SIGNATURE)
    total = len(data)
    while pos + 12 <= total:
        length = struct.unpack('!I', data[pos:pos + 4])[0]
        end = pos + 12 + length
        if end > total:
            raise ValueError('Malformed PNG chunk')
        chunk_type = data[pos + 4:pos + 8]
        if chunk_type in PNG_SAFE_CHUNKS:
            out.extend(data[pos:end])
        pos = end
        if chunk_type == b'IEND':
            break
    return bytes(out)


def _strip_jpeg_metadata(data):
    if not data.startswith(b'\xff\xd8'):
        return data
    out = bytearray(b'\xff\xd8')
    pos = 2
    total = len(data)
    while pos < total:
        if data[pos] != 0xFF:
            raise ValueError('Malformed JPEG marker stream')
        while pos < total and data[pos] == 0xFF:
            pos += 1
        if pos >= total:
            break
        marker = data[pos]
        pos += 1
        if marker == 0xD9:  # EOI
            out.extend(b'\xff\xd9')
            break
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:  # TEM / RSTn
            out.extend((0xFF, marker))
            continue
        if pos + 2 > total:
            raise ValueError('Truncated JPEG segment')
        seg_len = struct.unpack('!H', data[pos:pos + 2])[0]
        if seg_len < 2 or pos + seg_len > total:
            raise ValueError('Invalid JPEG segment length')
        seg_end = pos + seg_len
        seg_payload = data[pos + 2:seg_end]
        keep = True
        if marker == 0xFE:  # COM
            keep = False
        elif 0xE1 <= marker <= 0xEF:  # APP1 (EXIF/XMP) .. APP15 (IPTC/Adobe/etc.)
            keep = False
        elif marker == 0xE0 and not seg_payload.startswith(b'JFIF\x00'):
            keep = False
        if keep:
            out.extend((0xFF, marker))
            out.extend(data[pos:seg_end])
        pos = seg_end
        if marker == 0xDA:  # SOS -> scan entropy-coded data until next non-RST marker
            scan_start = pos
            while pos < total:
                if data[pos] != 0xFF:
                    pos += 1
                    continue
                next_pos = pos + 1
                while next_pos < total and data[next_pos] == 0xFF:
                    next_pos += 1
                if next_pos >= total:
                    pos = total
                    break
                nxt = data[next_pos]
                if nxt == 0x00 or 0xD0 <= nxt <= 0xD7:
                    pos = next_pos + 1
                    continue
                break
            out.extend(data[scan_start:pos])
    return bytes(out)


def _strip_webp_metadata(data):
    if len(data) < 12 or data[:4] != b'RIFF' or data[8:12] != b'WEBP':
        return data
    chunks = []
    pos = 12
    total = len(data)
    while pos + 8 <= total:
        fourcc = data[pos:pos + 4]
        size = struct.unpack('<I', data[pos + 4:pos + 8])[0]
        padded = size + (size & 1)
        end = pos + 8 + padded
        if end > total:
            return data
        payload = data[pos + 8:pos + 8 + size]
        if fourcc in (b'EXIF', b'XMP '):
            pos = end
            continue
        if fourcc == b'VP8X' and len(payload) >= 1:
            # Clear EXIF (bit 3 = 0x08) and XMP (bit 2 = 0x04) feature flags.
            payload = bytes([payload[0] & ~0x0C]) + payload[1:]
        chunk = bytearray(fourcc)
        chunk.extend(struct.pack('<I', len(payload)))
        chunk.extend(payload)
        if len(payload) & 1:
            chunk.append(0)
        chunks.append(bytes(chunk))
        pos = end
    body = b'WEBP' + b''.join(chunks)
    return b'RIFF' + struct.pack('<I', len(body)) + body


def _skip_gif_subblocks(data, pos):
    total = len(data)
    while pos < total:
        size = data[pos]
        pos += 1
        if size == 0:
            return pos
        pos += size
    return total


def _strip_gif_metadata(data):
    if len(data) < 13 or data[:6] not in (b'GIF87a', b'GIF89a'):
        return data
    pos = 13
    packed = data[10]
    if packed & 0x80:
        pos += 3 * (1 << ((packed & 0x07) + 1))
    if pos > len(data):
        return data
    out = bytearray(data[:pos])
    total = len(data)
    while pos < total:
        intro = data[pos]
        if intro == 0x3B:  # Trailer
            out.append(0x3B)
            break
        if intro == 0x2C:  # Image Descriptor
            if pos + 10 > total:
                return data
            start = pos
            lct_packed = data[pos + 9]
            pos += 10
            if lct_packed & 0x80:
                pos += 3 * (1 << ((lct_packed & 0x07) + 1))
            if pos >= total:
                return data
            pos += 1  # LZW minimum code size
            pos = _skip_gif_subblocks(data, pos)
            out.extend(data[start:pos])
        elif intro == 0x21:  # Extension
            if pos + 2 > total:
                return data
            label = data[pos + 1]
            start = pos
            if label == 0xFE:  # Comment Extension -> strip
                pos = _skip_gif_subblocks(data, pos + 2)
            elif label == 0xFF:  # Application Extension -> keep NETSCAPE2.0 only
                if pos + 3 > total:
                    return data
                block_size = data[pos + 2]
                app_id = data[pos + 3:pos + 3 + block_size]
                pos = _skip_gif_subblocks(data, pos + 3 + block_size)
                if app_id == b'NETSCAPE2.0':
                    out.extend(data[start:pos])
            elif label == 0xF9:  # Graphic Control Extension
                pos = _skip_gif_subblocks(data, pos + 2)
                out.extend(data[start:pos])
            elif label == 0x01:  # Plain Text Extension
                pos = _skip_gif_subblocks(data, pos + 2)
                out.extend(data[start:pos])
            else:
                pos = _skip_gif_subblocks(data, pos + 2)
        else:
            return data
    return bytes(out)


def strip_image_metadata(data, mime):
    """Strip EXIF, XMP, text comments and ancillary metadata without re-encoding pixels."""
    if mime == 'image/png':
        return _strip_png_metadata(data)
    if mime == 'image/jpeg':
        return _strip_jpeg_metadata(data)
    if mime == 'image/webp':
        return _strip_webp_metadata(data)
    if mime == 'image/gif':
        return _strip_gif_metadata(data)
    return data


def _detect_mime(data):
    if data.startswith(PNG_SIGNATURE):
        return 'image/png'
    if data.startswith(b'\xff\xd8\xff'):
        return 'image/jpeg'
    if data[:6] in (b'GIF87a', b'GIF89a'):
        return 'image/gif'
    if data[:4] == b'RIFF' and data[8:12] == b'WEBP':
        return 'image/webp'
    raise ValueError('image must be PNG, JPEG, GIF or WebP; export other figures locally first')


def _read_local_raster(value, field_name='image.path'):
    if not isinstance(value, str) or '://' in value or value.startswith('data:'):
        raise ValueError(f'{field_name} must name a local file')
    path = Path(value)
    if not path.is_absolute() or not path.is_file():
        raise ValueError(f'{field_name} must be an existing absolute local file')
    raw = path.read_bytes()
    mime = _detect_mime(raw)
    return strip_image_metadata(raw, mime), mime


def read_image(spec):
    if not isinstance(spec, dict):
        raise ValueError('image must be an object')
    data, mime = _read_local_raster(spec.get('path'), 'image.path')
    if not isinstance(spec.get('alt'), str) or not spec['alt'].strip():
        raise ValueError('image.alt must describe the figure')
    source = spec.get('source')
    if not isinstance(source, dict) or not source or not any(source.values()):
        raise ValueError('image.source must record its original reference')
    height = spec.get('height')
    if height is not None and (isinstance(height, bool) or not isinstance(height, (int, float)) or not 40 <= height <= 600):
        raise ValueError('image.height must be a number from 40 to 600')
    return data, mime


def read_optional_logo(logo_spec):
    """Validate optional user-supplied local brand logo; never ship a bundled logo."""
    if logo_spec is None:
        return None
    if not isinstance(logo_spec, dict):
        raise ValueError('brand_logo must be an object with a local path')
    data, mime = _read_local_raster(logo_spec.get('path'), 'brand_logo.path')
    alt = logo_spec.get('alt', 'Brand logo')
    if not isinstance(alt, str) or not alt.strip():
        raise ValueError('brand_logo.alt must be nonempty text')
    return data, mime, alt.strip()


def logo_html(logo_spec):
    loaded = read_optional_logo(logo_spec)
    if loaded is None:
        return ''
    data, mime, alt = loaded
    uri = 'data:' + mime + ';base64,' + base64.b64encode(data).decode('ascii')
    return f'<img alt="{html.escape(alt, quote=True)}" src="{uri}">'


def image_html(spec):
    data, mime = read_image(spec)
    uri = 'data:' + mime + ';base64,' + base64.b64encode(data).decode('ascii')
    alt = html.escape(spec['alt'], quote=True)
    sha = hashlib.sha256(data).hexdigest()
    sizing = f' style="height:{float(spec["height"]):g}px;flex:none"' if spec.get('height') is not None else ''
    return (f'<figure class="source-figure"{sizing}><img src="{uri}" alt="{alt}" '
            f'data-source-sha256="{sha}"></figure>')


def _scrub_image_ref(obj):
    if not isinstance(obj, dict):
        return
    if 'path' in obj:
        obj.pop('path', None)
        obj['embedded'] = True
    source = obj.get('source')
    if isinstance(source, dict):
        for key in list(source.keys()):
            val = source[key]
            if isinstance(val, str) and LOCAL_ABS_PATH_RE.match(val):
                source.pop(key, None)


def sanitize_embedded_model(spec):
    """Prepare deck-model for deliverable HTML: strip private notes and local file paths."""
    include_notes = spec.get('include_private_notes') is True
    clean = deepcopy(spec)
    clean.pop('include_private_notes', None)
    clean.pop('state_dir', None)
    if not include_notes:
        clean.pop('notes', None)
    if 'brand_logo' in clean:
        _scrub_image_ref(clean['brand_logo'])
    for slide in clean.get('slides', []):
        if not isinstance(slide, dict):
            continue
        if not include_notes:
            slide.pop('notes', None)
        if 'background' in slide:
            _scrub_image_ref(slide['background'])
        for panel in slide.get('panels', []):
            if not isinstance(panel, dict):
                continue
            for block in panel.get('blocks', []):
                if isinstance(block, dict) and block.get('type') == 'image':
                    _scrub_image_ref(block)
        for topic in slide.get('topics', []):
            if isinstance(topic, dict) and 'image' in topic:
                _scrub_image_ref(topic['image'])
    return clean
