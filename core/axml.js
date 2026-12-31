/* Binary AndroidManifest.xml (AXML) parser. No dependencies. */
(function (root) {
  'use strict';
  var ANDROID_NS = 'http://schemas.android.com/apk/res/android';

  function u16(d, p) { return d[p] | (d[p + 1] << 8); }
  function u32(d, p) { return (d[p] | (d[p + 1] << 8) | (d[p + 2] << 16) | (d[p + 3] << 24)) >>> 0; }

  function parseStringPool(d, off, hdrSize) {
    var count = u32(d, off + 8), flags = u32(d, off + 16), stringsStart = u32(d, off + 20);
    var utf8 = (flags & 0x100) !== 0;
    var out = new Array(count);
    var base = off + stringsStart;
    for (var i = 0; i < count; i++) {
      var p = base + u32(d, off + hdrSize + i * 4);
      if (utf8) {
        var n = d[p++]; if (n & 0x80) { n = ((n & 0x7f) << 8) | d[p++]; }
        var bl = d[p++]; if (bl & 0x80) { bl = ((bl & 0x7f) << 8) | d[p++]; }
        out[i] = utf8Decode(d, p, bl);
      } else {
        var len = u16(d, p); p += 2;
        if (len & 0x8000) { len = ((len & 0x7fff) << 16) | u16(d, p); p += 2; }
        out[i] = utf16Decode(d, p, len);
      }
    }
    return out;
  }

  function utf8Decode(d, p, len) {
    var end = p + len, s = '';
    while (p < end) {
      var b = d[p++];
      if (b < 0x80) s += String.fromCharCode(b);
      else if (b < 0xE0) s += String.fromCharCode(((b & 0x1F) << 6) | (d[p++] & 0x3F));
      else s += String.fromCharCode(((b & 0x0F) << 12) | ((d[p++] & 0x3F) << 6) | (d[p++] & 0x3F));
    }
    return s;
  }

  function utf16Decode(d, p, len) {
    var s = '';
    for (var i = 0; i < len; i++) s += String.fromCharCode(u16(d, p + i * 2));
    return s;
  }

  var TYPE_STRING = 0x03, TYPE_INT_DEC = 0x10, TYPE_INT_HEX = 0x11, TYPE_INT_BOOLEAN = 0x12, TYPE_REFERENCE = 0x01;

  function parse(buf) {
    var d = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    if (u16(d, 0) !== 0x0003) throw new Error('not an AXML file');
    var total = Math.min(u32(d, 4), d.length);
    var p = u16(d, 2);
    var strings = null, resIds = null;
    var stack = [], rootEl = null, cur = null;

    while (p + 8 <= total) {
      var type = u16(d, p), hdr = u16(d, p + 2), size = u32(d, p + 4);
      if (size < 8) break;
      if (type === 0x0001) {
        strings = parseStringPool(d, p, hdr);
      } else if (type === 0x0180) {
        resIds = []; var n = (size - hdr) >> 2;
        for (var i = 0; i < n; i++) resIds.push(u32(d, p + hdr + i * 4));
      } else if (type === 0x0102) {
        var ext = p + hdr;
        var nameIdx = u32(d, ext + 4), attrStart = u16(d, ext + 8), attrSize = u16(d, ext + 10), attrCount = u16(d, ext + 12);
        var el = { name: strings[nameIdx], attrs: {}, children: [], parent: cur };
        var ap = ext + attrStart;
        for (var a = 0; a < attrCount; a++, ap += attrSize) {
          var aNs = u32(d, ap), aName = u32(d, ap + 4), raw = u32(d, ap + 8);
          var dataType = d[ap + 15], data = u32(d, ap + 16);
          var key = strings[aName];
          var val;
          if (dataType === TYPE_STRING) val = raw !== 0xffffffff ? strings[raw] : strings[data];
          else if (dataType === TYPE_INT_BOOLEAN) val = data !== 0;
          else if (dataType === TYPE_INT_DEC || dataType === TYPE_INT_HEX) val = data | 0;
          else if (dataType === TYPE_REFERENCE) val = { ref: data };
          else val = raw !== 0xffffffff ? strings[raw] : data;
          var rec = { value: val, type: dataType, ns: aNs !== 0xffffffff ? strings[aNs] : null, resId: null };
          if (resIds && a < resIds.length) rec.resId = resIds[a];
          el.attrs[key] = rec;
        }
        if (cur) cur.children.push(el); else if (!rootEl) rootEl = el;
        stack.push(el); cur = el;
      } else if (type === 0x0103) {
        stack.pop(); cur = stack.length ? stack[stack.length - 1] : null;
      }
      p += size;
    }
    if (!rootEl) throw new Error('no root element in manifest');
    return rootEl;
  }

  function attr(el, name) {
    if (!el || !el.attrs[name]) return null;
    return el.attrs[name].value;
  }
  function kids(el, name) {
    if (!el) return [];
    return el.children.filter(function (c) { return !name || c.name === name; });
  }
  function find(el, name) {
    var out = [];
    (function walk(n) {
      for (var i = 0; i < n.children.length; i++) {
        if (n.children[i].name === name) out.push(n.children[i]);
        walk(n.children[i]);
      }
    })(el);
    return out;
  }

  root.SL = root.SL || {};
  root.SL.axml = { parse: parse, attr: attr, kids: kids, find: find, ANDROID_NS: ANDROID_NS };
})(typeof globalThis !== 'undefined' ? globalThis : this);
