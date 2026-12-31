/* Minimal DEX reader: string table, type ids, method references, class definitions. */
(function (root) {
  'use strict';
  function u16(d, p) { return d[p] | (d[p + 1] << 8); }
  function u32(d, p) { return (d[p] | (d[p + 1] << 8) | (d[p + 2] << 16) | (d[p + 3] << 24)) >>> 0; }

  function uleb(d, p) {
    var r = 0, shift = 0, b;
    do { b = d[p++]; r |= (b & 0x7f) << shift; shift += 7; } while (b & 0x80);
    return [r >>> 0, p];
  }

  function mutf8(d, p) {
    var out = '', b, c;
    while ((b = d[p]) !== 0) {
      if (b < 0x80) { out += String.fromCharCode(b); p++; }
      else if ((b & 0xe0) === 0xc0) { out += String.fromCharCode(((b & 0x1f) << 6) | (d[p + 1] & 0x3f)); p += 2; }
      else { out += String.fromCharCode(((b & 0x0f) << 12) | ((d[p + 1] & 0x3f) << 6) | (d[p + 2] & 0x3f)); p += 3; }
    }
    return out;
  }

  function readString(d, off) {
    var p = uleb(d, off)[1];
    return mutf8(d, p);
  }

  function parse(buf) {
    var d = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    if (d.length < 112 || d[0] !== 0x64 || d[1] !== 0x65 || d[2] !== 0x78) throw new Error('not a DEX file');
    var stringIdsSize = u32(d, 0x38), stringIdsOff = u32(d, 0x3c);
    var typeIdsSize = u32(d, 0x40), typeIdsOff = u32(d, 0x44);
    var methodIdsSize = u32(d, 0x58), methodIdsOff = u32(d, 0x5c);
    var fieldIdsSize = u32(d, 0x50), fieldIdsOff = u32(d, 0x54);
    var classDefsSize = u32(d, 0x60), classDefsOff = u32(d, 0x64);

    var strings = new Array(stringIdsSize);
    for (var i = 0; i < stringIdsSize; i++) {
      try { strings[i] = readString(d, u32(d, stringIdsOff + i * 4)); } catch (e) { strings[i] = ''; }
    }
    var types = new Array(typeIdsSize);
    for (var t = 0; t < typeIdsSize; t++) types[t] = strings[u32(d, typeIdsOff + t * 4)] || '';

    var methods = [];
    for (var m = 0; m < methodIdsSize; m++) {
      var o = methodIdsOff + m * 8;
      var cls = types[u16(d, o)] || '';
      var name = strings[u32(d, o + 4)] || '';
      methods.push({ cls: cls, name: name });
    }
    var fields = [];
    for (var fi = 0; fi < fieldIdsSize; fi++) {
      var fo = fieldIdsOff + fi * 8;
      fields.push({ cls: types[u16(d, fo)] || '', name: strings[u32(d, fo + 4)] || '' });
    }
    var classes = [];
    for (var c = 0; c < classDefsSize; c++) {
      var co = classDefsOff + c * 32;
      classes.push(types[u32(d, co)] || '');
    }
    return { strings: strings, types: types, methods: methods, fields: fields, classes: classes };
  }

  root.SL = root.SL || {};
  root.SL.dex = { parse: parse };
})(typeof globalThis !== 'undefined' ? globalThis : this);
