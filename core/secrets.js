/* Secret extraction from DEX string tables: one finding per key, typed. */
(function (root) {
  'use strict';

  var AWS_ID = /\b(?:AKIA|ASIA|AIDA|AROA|AIPA|ANPA|ANVA|ASCA|AGPA)[0-9A-Z]{16}(?![0-9A-Z])/g;
  var GOOGLE_KEY = /AIza[0-9A-Za-z_\-]{35}/g;
  var PRIVATE_KEY = /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]{0,4000}?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g;
  var BEARER = /\bBearer\s+([A-Za-z0-9\-._~+\/]{16,})/g;
  var PASS_ASSIGN = /(?:password|passwd|pwd|pass|secret|api_?key|apikey|token|كلمة\s*السر|كلمة\s*المرور)\s*[:=]\s*["']?([^\s"'<>,;\)\}]{3,80})/gi;
  var AWS_SECRET_CTX = /(?:aws_?secret_?access_?key|secret_?access_?key|aws_?secret)["'\s:=]+([A-Za-z0-9\/+=]{40})/i;
  var AWS_SECRET_SHAPE = /^[A-Za-z0-9\/+=]{40}$/;

  var TYPES = {
    aws_id: { ar: 'مفتاح AWS (معرّف)', severity: 'high' },
    aws_secret: { ar: 'مفتاح AWS (سري)', severity: 'high' },
    google_key: { ar: 'مفتاح Google API', severity: 'high' },
    private_key: { ar: 'مفتاح خاص كامل', severity: 'high' },
    bearer: { ar: 'توكن Bearer', severity: 'high' },
    password: { ar: 'كلمة مرور مكتوبة في الكود', severity: 'medium' }
  };

  function looksRandomish(s) {
    return /[A-Z]/.test(s) && /[a-z]/.test(s) && /\d/.test(s);
  }

  var GLUE_WORDS = ['password', 'passwd', 'pwd', 'secret', 'token', 'apikey', 'api_key', 'https', 'http', 'aws'];

  // A key glued to the next token in the same string: if the chars right after the match
  // complete a known word together with the match's tail, the tail belongs to that word.
  function unglue(value, rest) {
    for (var k = 1; k <= 4 && k < value.length; k++) {
      for (var i = 0; i < GLUE_WORDS.length; i++) {
        var w = GLUE_WORDS[i];
        if (w.length > k && rest.indexOf(w.slice(k)) === 0) return value.slice(0, value.length - k);
      }
    }
    return value;
  }

  function collect(strings, fileOf) {
    var found = [], seen = {};
    function add(type, value, where, note) {
      var key = type + '|' + value;
      if (seen[key]) return;
      seen[key] = true;
      found.push({ type: type, label: TYPES[type].ar, severity: TYPES[type].severity, value: value, where: where, note: note || null });
    }

    for (var i = 0; i < strings.length; i++) {
      var s = strings[i];
      if (!s || s.length < 6) continue;
      var m, where = fileOf(i);
      AWS_ID.lastIndex = 0;
      while ((m = AWS_ID.exec(s))) {
        add('aws_id', unglue(m[0], s.slice(m.index + m[0].length)), where, null);
        // paired secret in the same string
        var rest = s.slice(m.index + m[0].length);
        var cand = /[A-Za-z0-9\/+=]{40}/.exec(rest);
        if (cand && looksRandomish(cand[0])) add('aws_secret', cand[0], where, 'مجاور للمعرّف في نفس النص');
        // or the neighbouring string in the pool
        var nxt = strings[i + 1] || '';
        if (AWS_SECRET_SHAPE.test(nxt.trim()) && looksRandomish(nxt.trim())) add('aws_secret', nxt.trim(), where, 'في النص التالي مباشرة');
      }
      var am = AWS_SECRET_CTX.exec(s);
      if (am) add('aws_secret', am[1], where, 'مذكور صراحة كسرّ');
      GOOGLE_KEY.lastIndex = 0;
      while ((m = GOOGLE_KEY.exec(s))) {
        var gval = unglue(m[0], s.slice(m.index + m[0].length));
        add('google_key', gval, where, gval !== m[0] ? 'ملتصق بنص آخر في نفس السطر' : null);
      }
      PRIVATE_KEY.lastIndex = 0;
      while ((m = PRIVATE_KEY.exec(s))) add('private_key', m[0].length > 120 ? m[0].slice(0, 60) + '…' : m[0], where, null);
      BEARER.lastIndex = 0;
      while ((m = BEARER.exec(s))) add('bearer', m[1], where, null);
      if (s.length < 400) {
        PASS_ASSIGN.lastIndex = 0;
        while ((m = PASS_ASSIGN.exec(s))) {
          var v = m[1].split(/https?:\/\//)[0].replace(/[.,;!?]+$/, '');
          if (v.length < 3) continue;
          if (/^(true|false|null|none|password|passwd|pwd|string|text|empty)$/i.test(v)) continue;
          add('password', v, where, 'السطر: ' + s.slice(0, 90).replace(/\s+/g, ' '));
        }
      }
    }
    return found;
  }

  function urls(strings) {
    var seen = {}, out = [];
    var re = /https?:\/\/[A-Za-z0-9\-._~:\/?#\[\]@!$&'()*+,;=%]+/g;
    for (var i = 0; i < strings.length; i++) {
      var s = strings[i]; if (!s) continue;
      var m; re.lastIndex = 0;
      while ((m = re.exec(s))) {
        var url = m[0].replace(/[.,)\]}'"]+$/, '');
        var host = (url.match(/^https?:\/\/([^\/:?#]+)/) || [])[1] || '';
        if (!host) continue;
        var k = host.toLowerCase();
        if (seen[k]) continue;
        seen[k] = true;
        out.push({ host: host, scheme: url.slice(0, url.indexOf(':')), url: url.length > 120 ? url.slice(0, 120) + '…' : url });
      }
    }
    return out;
  }

  root.SL = root.SL || {};
  root.SL.secrets = { collect: collect, urls: urls, TYPES: TYPES };
})(typeof globalThis !== 'undefined' ? globalThis : this);
