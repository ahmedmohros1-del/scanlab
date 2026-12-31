/* Renders an analysis result into HTML. */
(function (root) {
  'use strict';
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function brk(name) { return esc(name).replace(/_/g, '_<wbr>'); }
  function kb(n) { return n >= 1048576 ? (n / 1048576).toFixed(1) + ' ميجا' : Math.round(n / 1024) + ' كيلو'; }
  function date(d) { return d ? d.toISOString().slice(0, 10) : '—'; }
  function fpColon(hex) { return (hex || '').toUpperCase().replace(/(.{2})(?!$)/g, '$1:'); }
  function sevPill(sev) {
    var map = { high: ['high', 'مرتفع'], mid: ['mid', 'متوسط'], low: ['low', 'منخفض'] };
    var m = map[sev] || map.low;
    return '<span class="pill ' + m[0] + '">' + m[1] + '</span>';
  }
  function copyBtn(text, label) {
    return '<button class="copy" data-copy="' + esc(text) + '">' + (label || 'نسخ') + '</button>';
  }

  var LEVEL_ORDER = ['dangerous', 'special', 'policy', 'normal', 'unknown'];
  var LEVEL_LABEL = { dangerous: 'صلاحيات خطرة', special: 'وصول خاص', policy: 'مقيّدة بسياسة جوجل', normal: 'صلاحيات عادية', unknown: 'مش معروفة التصنيف' };

  function summary(r) {
    var s = r.sig;
    return '' +
      '<div class="card">' +
      '<div class="spread"><h2 style="margin:0">' + esc(r.app.package) + '</h2>' +
      '<span class="pill ' + r.risk.sev + '">' + esc(r.risk.label) + ' · ' + r.risk.score + '/100</span></div>' +
      '<div class="small muted" style="margin:2px 0 12px">إصدار ' + esc(r.app.versionName || '—') + ' (كود ' + esc(r.app.versionCode == null ? '—' : r.app.versionCode) + ') · ' + kb(r.file.size) + ' · minSdk ' + esc(r.app.minSdk == null ? '—' : r.app.minSdk) + ' · targetSdk ' + esc(r.app.targetSdk == null ? '—' : r.app.targetSdk) + '</div>' +
      '<div class="kv">' +
      '<div class="muted">الملف</div><div class="mono small">' + esc(r.file.name) + '</div>' +
      '<div class="muted">بصمة الملف</div><div class="mono small">' + esc(r.file.sha256 || '') + (r.file.sha256 ? '<div style="margin-top:4px">' + copyBtn(r.file.sha256, 'نسخ') + '</div>' : '') + '</div>' +
      '<div class="muted">الصلاحيات</div><div>' + r.counts.perms + ' معلنة · <b>' + r.counts.used + '</b> الكود بيستخدمها · ' + r.counts.unusedSensitive + ' حساسة بدون استخدام</div>' +
      '<div class="muted">الأسرار</div><div>' + (r.secrets.length ? r.secrets.length + ' في الكود' : 'مفيش') + '</div>' +
      '</div></div>';
  }

  function headlines(r) {
    var h = '<div class="card"><h2>أهم ' + Math.min(3, r.headline.length) + '</h2>';
    r.headline.forEach(function (f) {
      h += '<div class="headline ' + f.sev + '" style="margin-bottom:10px">' +
        '<div class="t">' + esc(f.title) + ' ' + sevPill(f.sev) + '</div>' +
        '<div class="d">' + esc(f.detail) + '</div></div>';
    });
    if (r.findings.length > 3) {
      h += '<details><summary class="small" style="color:var(--brand);cursor:pointer">' + (r.findings.length - 3) + ' ملاحظة كمان</summary><ul class="ev" style="padding-right:16px;margin-top:8px">';
      r.findings.slice(3).forEach(function (f) { h += '<li><b>' + esc(f.title) + '</b> — ' + esc(f.detail) + '</li>'; });
      h += '</ul></details>';
    }
    return h + '</div>';
  }

  function permRow(p) {
    var badge = !p.hasRule
      ? '<span class="pill grey" title="مفيش استدعاء API معروف مرتبط بالصلاحية دي">مش قادر أتحقق</span>'
      : p.used
        ? '<span class="pill brand">الكود بيستخدمها</span>'
        : '<span class="pill outline">معلنة ومش مستخدمة</span>';
    var h = '<div class="perm"><div class="spread" style="flex-wrap:nowrap;align-items:flex-start"><div style="min-width:0">' +
      '<div class="name">' + (p.group && p.group !== p.short ? esc(p.group) + ' ' : '') + '<span class="sub mono">' + brk(p.short) + '</span></div>' +
      (p.maxSdkVersion != null ? '<div class="sub">لحد أندرويد API ' + esc(p.maxSdkVersion) + ' بس</div>' : '') +
      '</div><div style="flex:0 0 auto">' + badge + '</div></div>';
    if (p.used && p.evidence.length) {
      h += '<details><summary>إيه اللي في الكود (' + p.evidence.length + ')</summary><ul class="ev">';
      p.evidence.forEach(function (e) { h += '<li class="mono">' + esc(e.what) + (e.count > 1 ? ' ×' + e.count : '') + '</li>'; });
      h += '</ul></details>';
    }
    return h + '</div>';
  }

  function permissions(r) {
    var h = '<div class="card"><h2>الصلاحيات <span class="count">' + r.counts.perms + '</span></h2>' +
      '<div class="note small">الصلاحية "مستخدمة" معناها إن الكود فيه استدعاء حقيقي للـ API بتاعها في classes.dex — مش مجرد اسم في المانيفست.</div>';
    LEVEL_ORDER.forEach(function (level) {
      var list = r.perms.filter(function (p) { return p.level === level; });
      if (!list.length) return;
      list.sort(function (a, b) { return (b.used ? 1 : 0) - (a.used ? 1 : 0); });
      var body = list.map(permRow).join('');
      var head = '<div class="spread" style="margin-top:14px"><h2 style="font-size:15px;margin:0">' + LEVEL_LABEL[level] + ' <span class="count">' + list.length + '</span></h2></div>';
      if (level === 'normal' || level === 'unknown') {
        h += '<details><summary style="cursor:pointer;color:var(--brand);font-size:14px;margin-top:14px">' + LEVEL_LABEL[level] + ' (' + list.length + ')</summary>' + body + '</details>';
      } else {
        h += head + body;
      }
    });
    if (r.undeclared.length) {
      h += '<div class="warn small" style="margin-top:12px">الكود بيستخدم API محتاج صلاحية مش معلنة: ' + r.undeclared.map(function (u) { return esc(u.short); }).join('، ') + '</div>';
    }
    return h + '</div>';
  }

  function secrets(r) {
    if (!r.secrets.length) return '<div class="card"><h2>الأسرار</h2><div class="muted small">مفيش مفاتيح أو كلمات مرور ظاهرة في نصوص الكود.</div></div>';
    var h = '<div class="card"><h2>الأسرار <span class="count">' + r.secrets.length + '</span></h2>';
    r.secrets.forEach(function (s) {
      h += '<div class="secret"><div class="sec-head"><div class="name small" style="font-weight:600">' + esc(s.label) + '</div>' +
        '<div>' + sevPill(s.severity) + ' ' + copyBtn(s.value) + '</div></div>' +
        '<div class="val mono">' + esc(s.value.length > 110 ? s.value.slice(0, 110) + '…' : s.value) + '</div>' +
        (s.note ? '<div class="small muted" style="margin-top:4px;word-break:break-all">' + esc(s.note.length > 70 ? s.note.slice(0, 70) + '…' : s.note) + '</div>' : '') +
        '<div class="small muted" style="margin-top:2px">المكان: ' + esc(s.where || 'classes.dex') + '</div></div>';
    });
    return h + '</div>';
  }

  function signature(r) {
    var s = r.sig, c = s.cert || {};
    var schemes = ['v1', 'v2', 'v3'].map(function (v) {
      return s.schemes.indexOf(v) >= 0 ? '<span class="pill low">' + v + ' ✓</span>' : '<span class="pill grey">' + v + ' —</span>';
    }).join(' ');
    var h = '<div class="card"><h2>التوقيع</h2><div class="row" style="flex-wrap:wrap;gap:6px;margin-bottom:10px">' + schemes + '</div>';
    if (s.fingerprintHex) {
      h += '<div class="small muted">بصمة الشهادة SHA-256</div>' +
        '<div class="mono small" style="margin:2px 0 6px">' + esc(fpColon(s.fingerprintHex)) + '</div>' +
        '<div>' + copyBtn(s.fingerprintHex, 'نسخ البصمة') + '</div>';
    }
    h += '<div class="kv small" style="margin-top:12px">' +
      '<div class="muted">الاسم</div><div>' + esc(c.CN || '—') + '</div>' +
      '<div class="muted">الجهة</div><div>' + esc(c.O || '—') + ' ' + (c.C ? '· ' + esc(c.C) : '') + '</div>' +
      '<div class="muted">صالح من</div><div>' + date(c.notBefore) + '</div>' +
      '<div class="muted">لحد</div><div>' + date(c.notAfter) + '</div>' +
      '<div class="muted">الرقم التسلسلي</div><div class="mono">' + esc(c.serial || '—') + '</div>' +
      '</div>';
    var notes = [];
    if (s.selfSigned) notes.push('شهادة موقّعة بنفسها (self-signed) — عادي لأي تطبيق مش من متجر.');
    if (s.v2Verified === true) notes.push('توقيع v2 اتحقق منه رياضيًا على الجهاز.');
    if (s.v2Verified === false) notes.push('توقيع v2 موجود بس مش متحقّق — الملف ممكن يكون اتعدّل.');
    if (s.v1FingerprintMismatch) notes.push('شهادة v1 مختلفة عن v2/v3.');
    if (s.expired) notes.push('الشهادة منتهية.');
    if (s.debugCert) notes.push('دي شهادة تصحيح (debug).');
    if (notes.length) h += '<div class="small muted" style="margin-top:10px">' + notes.map(esc).join('<br>') + '</div>';
    return h + '</div>';
  }

  function components(r) {
    var KIND = { activity: 'شاشة', 'activity-alias': 'شاشة (alias)', service: 'خدمة', receiver: 'مستقبل بثّ', provider: 'مزوّد بيانات' };
    var rows = function (list) {
      var out = '<table><thead><tr><th>النوع</th><th>الاسم</th><th>الحالة</th></tr></thead><tbody>';
      list.forEach(function (c) {
        var state = c.launcher ? '<span class="pill brand">شاشة الفتح</span>'
          : c.permission ? '<span class="pill grey">محمي بصلاحية</span>'
            : c.exported ? '<span class="pill mid">مكشوف</span>'
              : '<span class="pill grey">مقفول</span>';
        out += '<tr><td class="small" style="width:56px">' + (KIND[c.kind] || c.kind) + '</td><td class="mono small" style="overflow-wrap:anywhere">' + esc(c.name.split('.').pop()) + '</td><td style="width:92px">' + state + '</td></tr>';
      });
      return out + '</tbody></table>';
    };
    var shown = r.components.filter(function (c) { return c.launcher || c.exported; });
    var rest = r.components.filter(function (c) { return !c.launcher && !c.exported; });
    var h = '<div class="card"><h2>المكوّنات <span class="count">' + r.components.length + '</span></h2>' + rows(shown);
    if (rest.length) h += '<details><summary style="cursor:pointer;color:var(--brand);font-size:14px;margin-top:8px">' + rest.length + ' مكوّن مقفول</summary>' + rows(rest) + '</details>';
    h += '<div class="small muted" style="margin-top:8px">شاشة الفتح مكشوفة بحكم إنها شاشة فتح — مفيش داعي تتحسب خطر.</div></div>';
    return h;
  }

  function links(r) {
    if (!r.urls.length) return '';
    var h = '<div class="card"><h2>روابط في الكود <span class="count">' + r.urls.length + '</span></h2><table><tbody>';
    r.urls.slice(0, 12).forEach(function (u) {
      h += '<tr><td class="mono small">' + esc(u.host) + '</td><td style="width:74px">' +
        (u.scheme === 'http' ? '<span class="pill mid">http</span>' : '<span class="pill grey">https</span>') + '</td></tr>';
    });
    h += '</tbody></table></div>';
    return h;
  }

  function render(r) {
    return summary(r) + headlines(r) + permissions(r) + secrets(r) + signature(r) + components(r) + links(r);
  }

  root.SL = root.SL || {};
  root.SL.report = { render: render, esc: esc };
})(typeof globalThis !== 'undefined' ? globalThis : this);
