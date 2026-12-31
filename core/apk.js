/* APK container reading: zip entries, signing block, certificates (v1/v2/v3), DER parsing. */
(function (root) {
  'use strict';
  function u16(d,p){return d[p]|(d[p+1]<<8);}
  function u32(d,p){return (d[p]|(d[p+1]<<8)|(d[p+2]<<16)|(d[p+3]<<24))>>>0;}
  function u64(d,p){return u32(d,p)+u32(d,p+4)*4294967296;}

  function readZip(bytes) {
    var fflate = root.fflate;
    var all = fflate.unzipSync(bytes, { filter: function (f) { return true; } });
    return all;
  }

  function zipNames(bytes) {
    // cheap listing without inflating: read central directory
    var d = bytes, n = d.length, eocd = -1;
    for (var i = n - 22; i >= Math.max(0, n - 66000); i--) {
      if (d[i] === 0x50 && d[i+1] === 0x4b && d[i+2] === 0x05 && d[i+3] === 0x06) { eocd = i; break; }
    }
    if (eocd < 0) return [];
    var count = u16(d, eocd + 10), off = u32(d, eocd + 16), out = [];
    for (var c = 0; c < count; c++) {
      if (u32(d, off) !== 0x02014b50) break;
      var nameLen = u16(d, off + 28), extraLen = u16(d, off + 30), cmtLen = u16(d, off + 32);
      var name = '';
      for (var k = 0; k < nameLen; k++) name += String.fromCharCode(d[off + 46 + k]);
      out.push({ name: name, method: u16(d, off + 10), compressedSize: u32(d, off + 20), size: u32(d, off + 24) });
      off += 46 + nameLen + extraLen + cmtLen;
    }
    return out;
  }

  function sigBlock(d) {
    var magic = 'APK Sig Block 42';
    var i = -1;
    for (var p = d.length - 16; p >= 0; p--) {
      var ok = true;
      for (var k = 0; k < 16; k++) if (d[p + k] !== magic.charCodeAt(k)) { ok = false; break; }
      if (ok) { i = p; break; }
    }
    if (i < 0) return null;
    var size2 = u64(d, i - 8);
    var start = i + 16 - size2 - 8;
    if (start < 0 || size2 > d.length) return null;
    var pairs = {};
    var q = start + 8, end = i - 8;
    while (q + 12 <= end) {
      var len = u64(d, q), id = u32(d, q + 8);
      pairs[id] = d.subarray(q + 12, q + 8 + len);
      if (len < 4) break;
      q += 8 + len;
    }
    return pairs;
  }

  function lp(d, p) { var n = u32(d, p); return [d.subarray(p + 4, p + 4 + n), p + 4 + n]; }

  function parseSchemeBlock(blk, isV3) {
    var seq = lp(blk, 0)[0];
    var signers = [], off = 0;
    while (off + 4 <= seq.length) {
      var s = lp(seq, off); var signer = s[0]; off = s[1];
      if (!signer.length) break;
      var sd = lp(signer, 0); var signedData = sd[0]; var sp = sd[1];
      var minSdk = null, maxSdk = null;
      if (isV3) { minSdk = u32(signer, sp); maxSdk = u32(signer, sp + 4); sp += 8; }
      var sigs = lp(signer, sp); sp = sigs[1];
      var pub = lp(signer, sp); var pubKey = pub[0];
      var digests = lp(signedData, 0)[0];
      var certsBlk = lp(signedData, lp(signedData, 0)[1])[0];
      var certs = [], cp = 0;
      while (cp + 4 <= certsBlk.length) { var cc = lp(certsBlk, cp); if (!cc[0].length) break; certs.push(cc[0]); cp = cc[1]; }
      var sigList = [], sq = 0;
      while (sq + 8 <= sigs[0].length) {
        var recLen = u32(sigs[0], sq);
        if (recLen < 4 || sq + 4 + recLen > sigs[0].length) break;
        var alg = u32(sigs[0], sq + 4);
        var sigLen = u32(sigs[0], sq + 8);
        sigList.push({ alg: alg, sig: sigs[0].subarray(sq + 12, sq + 12 + sigLen) });
        sq += 4 + recLen;
      }
      signers.push({ signedData: signedData, certs: certs, sigs: sigList, pubKey: pubKey, minSdk: minSdk, maxSdk: maxSdk });
    }
    return signers;
  }

  function findPkcs7Cert(der) {
    // ContentInfo -> [0] SignedData -> certificates [0] -> first Certificate
    function readTLV(d, p) {
      var tag = d[p], len = d[p + 1], hdr = 2;
      if (len & 0x80) { var nb = len & 0x7f; len = 0; for (var i = 0; i < nb; i++) len = len * 256 + d[p + 2 + i]; hdr = 2 + nb; }
      return { tag: tag, start: p, headerLen: hdr, len: len, body: p + hdr, end: p + hdr + len };
    }
    function children(d, node) {
      var out = [], p = node.body;
      while (p < node.end) { var t = readTLV(d, p); out.push(t); p = t.end; }
      return out;
    }
    try {
      var ci = readTLV(der, 0);
      var ciKids = children(der, ci);
      var sdWrap = ciKids[1];
      var sd = readTLV(der, sdWrap.body);
      var kids = children(der, sd);
      for (var i = 0; i < kids.length; i++) {
        if (kids[i].tag === 0xa0) {
          var certs = children(der, kids[i]);
          if (certs.length) return der.subarray(certs[0].start, certs[0].end);
        }
      }
    } catch (e) { return null; }
    return null;
  }

  var OIDS = { '2.5.4.3': 'CN', '2.5.4.6': 'C', '2.5.4.7': 'L', '2.5.4.8': 'ST', '2.5.4.10': 'O', '2.5.4.11': 'OU', '1.2.840.113549.1.9.1': 'emailAddress' };

  function readOid(d, node) {
    var s = [], v = 0, first = true, b;
    var p = node.body, end = node.end, out = [];
    v = 0;
    for (; p < end; p++) {
      b = d[p]; v = v * 128 + (b & 0x7f);
      if (!(b & 0x80)) {
        if (first) { out.push(Math.floor(v / 40), v % 40); first = false; }
        else out.push(v);
        v = 0;
      }
    }
    return out.join('.');
  }

  function parseName(d, node) {
    var res = {};
    function tlv(p) {
      var tag = d[p], len = d[p + 1], hdr = 2;
      if (len & 0x80) { var nb = len & 0x7f; len = 0; for (var i = 0; i < nb; i++) len = len * 256 + d[p + 2 + i]; hdr = 2 + nb; }
      return { tag: tag, start: p, headerLen: hdr, len: len, body: p + hdr, end: p + hdr + len };
    }
    function kids(n) { var o = [], p = n.body; while (p < n.end) { var t = tlv(p); o.push(t); p = t.end; } return o; }
    try {
      kids(node).forEach(function (set) {
        kids(set).forEach(function (seq) {
          var parts = kids(seq);
          if (parts.length < 2) return;
          var oid = readOid(d, parts[0]);
          var val = '';
          for (var i = parts[1].body; i < parts[1].end; i++) val += String.fromCharCode(d[i]);
          var key = OIDS[oid] || oid;
          res[key] = decodeUtf8(val);
        });
      });
    } catch (e) {}
    return res;
  }

  function decodeUtf8(s) {
    try { return decodeURIComponent(escape(s)); } catch (e) { return s; }
  }

  function parseCert(der) {
    function tlv(p) {
      var tag = der[p], len = der[p + 1], hdr = 2;
      if (len & 0x80) { var nb = len & 0x7f; len = 0; for (var i = 0; i < nb; i++) len = len * 256 + der[p + 2 + i]; hdr = 2 + nb; }
      return { tag: tag, start: p, headerLen: hdr, len: len, body: p + hdr, end: p + hdr + len };
    }
    function kids(n) { var o = [], p = n.body; while (p < n.end) { var t = tlv(p); o.push(t); p = t.end; } return o; }
    var out = { subject: {}, issuer: {}, serial: null, notBefore: null, notAfter: null };
    try {
      var cert = tlv(0);
      var top = kids(cert);
      var tbs = top[0];
      var fields = kids(tbs);
      var idx = 0;
      if (fields[0].tag === 0xa0) idx = 1;
      var serialNode = fields[idx];
      var sn = '';
      for (var i = serialNode.body; i < serialNode.end; i++) sn += ('0' + der[i].toString(16)).slice(-2);
      out.serial = sn.replace(/^00/, '').toUpperCase();
      var issuer = fields[idx + 2], validity = fields[idx + 3], subject = fields[idx + 4];
      out.issuer = parseName(der, issuer);
      out.subject = parseName(der, subject);
      var vk = kids(validity);
      out.notBefore = parseTime(der, vk[0]);
      out.notAfter = parseTime(der, vk[1]);
    } catch (e) {}
    return out;
  }

  function parseTime(d, node) {
    var s = '';
    for (var i = node.body; i < node.end; i++) s += String.fromCharCode(d[i]);
    var m;
    if ((m = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(s))) {
      var yy = parseInt(m[1], 10); yy += yy < 50 ? 2000 : 1900;
      return new Date(Date.UTC(yy, parseInt(m[2], 10) - 1, parseInt(m[3], 10), parseInt(m[4], 10), parseInt(m[5], 10), parseInt(m[6], 10)));
    }
    if ((m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(s))) {
      return new Date(Date.UTC(parseInt(m[1], 10), parseInt(m[2], 10) - 1, parseInt(m[3], 10), parseInt(m[4], 10), parseInt(m[5], 10), parseInt(m[6], 10)));
    }
    return null;
  }

  root.SL = root.SL || {};
  root.SL.apk = {
    u16: u16, u32: u32, u64: u64,
    readZip: readZip, zipNames: zipNames, sigBlock: sigBlock, parseSchemeBlock: parseSchemeBlock,
    findPkcs7Cert: findPkcs7Cert, parseCert: parseCert
  };
})(typeof globalThis !== 'undefined' ? globalThis : this);
