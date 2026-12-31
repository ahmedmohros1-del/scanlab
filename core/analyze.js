/* Orchestrates one APK analysis. Pure data in, report object out. */
(function (root) {
  'use strict';
  var SL = root.SL;

  function normName(pkg, name) {
    if (!name) return '';
    if (name.charAt(0) === '.') return pkg + name;
    if (name.indexOf('.') < 0) return pkg + '.' + name;
    return name;
  }

  function buildIndexes(dexList) {
    var methods = new Map(), fields = new Map(), strings = [], stringsByFile = [];
    dexList.forEach(function (d) {
      d.methods.forEach(function (m) {
        var mm = methods.get(m.cls); if (!mm) { mm = new Map(); methods.set(m.cls, mm); }
        mm.set(m.name, (mm.get(m.name) || 0) + 1);
      });
      d.fields.forEach(function (f) {
        var ff = fields.get(f.cls); if (!ff) { ff = new Map(); fields.set(f.cls, ff); }
        ff.set(f.name, (ff.get(f.name) || 0) + 1);
      });
      d.strings.forEach(function (s) { if (s) { strings.push(s); stringsByFile.push(d.file); } });
    });
    return { methods: methods, fields: fields, strings: strings, stringsByFile: stringsByFile, joined: strings.join('\n') };
  }

  function matchRule(rule, idx) {
    var hits = [];
    if (rule.cls) {
      var mm = idx.methods.get(rule.cls);
      if (rule.methods) {
        rule.methods.forEach(function (name) {
          if (mm && mm.get(name)) hits.push({ what: rule.cls.replace(/^L|;$/g, '').replace(/\//g, '.') + '.' + name, count: mm.get(name) });
        });
      } else if (mm) {
        var total = 0; mm.forEach(function (c) { total += c; });
        hits.push({ what: rule.cls.replace(/^L|;$/g, '').replace(/\//g, '.'), count: total });
      }
      if (rule.fields) {
        var ff = idx.fields.get(rule.cls);
        rule.fields.forEach(function (name) {
          if (ff && ff.get(name)) hits.push({ what: rule.cls.replace(/^L|;$/g, '').replace(/\//g, '.') + '.' + name, count: ff.get(name) });
        });
      }
    }
    if (rule.clsPrefix) {
      idx.methods.forEach(function (mm, cls) {
        if (cls.indexOf(rule.clsPrefix) === 0) {
          var total = 0; mm.forEach(function (c) { total += c; });
          if (total) hits.push({ what: cls.replace(/^L|;$/g, '').replace(/\//g, '.'), count: total });
        }
      });
    }
    if (rule.str) {
      var re = new RegExp(rule.str, 'i');
      var m = re.exec(idx.joined);
      if (m) hits.push({ what: rule.label || rule.str, count: 1, sample: m[0].slice(0, 60) });
    }
    return hits;
  }

  function analysePermissions(manifest, idx) {
    var declared = manifest.permissions;
    var out = [], declaredShort = {};
    declared.forEach(function (p) {
      var cls = SL.perm.classify(p.name);
      var short = p.name.replace(/^android\.permission\./, '');
      declaredShort[short] = true;
      var rules = SL.perm.API[short] || [];
      var evidence = [], used = false;
      rules.forEach(function (r) {
        var hits = matchRule(r, idx);
        if (hits.length) { used = true; evidence = evidence.concat(hits); }
      });
      evidence = evidence.slice(0, 6);
      out.push({
        name: p.name, short: short, level: cls.level, group: cls.group, maxSdkVersion: p.maxSdkVersion,
        hasRule: rules.length > 0, used: used, evidence: evidence
      });
    });
    var undeclared = [];
    Object.keys(SL.perm.API).forEach(function (short) {
      if (declaredShort[short]) return;
      var related = (SL.perm.RELATED[short] || []).some(function (r) { return declaredShort[r]; });
      if (related) return;
      var evidence = [];
      SL.perm.API[short].forEach(function (r) {
        if (!r.methods && !r.str) return; // only specific calls count, not a whole package being referenced
        evidence = evidence.concat(matchRule(r, idx));
      });
      if (evidence.length) undeclared.push({ short: short, evidence: evidence.slice(0, 4) });
    });
    return { list: out, undeclared: undeclared };
  }

  function analyseSignature(bytes, zip) {
    var res = { schemes: [], cert: null, fingerprint: null, v1Fingerprint: null, v2Verified: null, selfSigned: null, expired: null, debugCert: null };
    var pairs = SL.apk.sigBlock(bytes);
    if (pairs) {
      if (pairs[0x7109871a]) res.schemes.push('v2');
      if (pairs[0xf05368c0]) res.schemes.push('v3');
    }
    var v2cert = null, v2signer = null;
    if (pairs && pairs[0x7109871a]) {
      try {
        var signers = SL.apk.parseSchemeBlock(pairs[0x7109871a], false);
        if (signers.length) { v2signer = signers[0]; v2cert = signers[0].certs[0]; }
      } catch (e) {}
    }
    var v1cert = null;
    Object.keys(zip).forEach(function (n) {
      if (!/^META-INF\/[^\/]+\.(RSA|DSA|EC)$/i.test(n)) return;
      res.schemes.push('v1');
      try {
        var c = SL.apk.findPkcs7Cert(zip[n]);
        if (c && !v1cert) v1cert = c;
      } catch (e) {}
    });
    res.schemes = Array.from(new Set(res.schemes));
    var certBytes = v2cert || v1cert;
    if (certBytes) {
      res.certBytes = certBytes;
      var pc = SL.apk.parseCert(certBytes);
      res.cert = {
        CN: (pc.subject && pc.subject.CN) || '', O: (pc.subject && pc.subject.O) || '', C: (pc.subject && pc.subject.C) || '',
        issuerCN: (pc.issuer && pc.issuer.CN) || '', serial: pc.serial, notBefore: pc.notBefore, notAfter: pc.notAfter, raw: pc
      };
      var now = Date.now();
      res.selfSigned = JSON.stringify(pc.subject) === JSON.stringify(pc.issuer);
      res.expired = res.cert.notAfter ? res.cert.notAfter.getTime() < now : null;
      res.debugCert = /android debug/i.test(res.cert.CN);
    }
    res.v1CertBytes = v1cert;
    res.v1FingerprintMismatch = !!(v1cert && v2cert && !sameBytes(v1cert, v2cert));
    res.v2signer = v2signer;
    return res;
  }

  function sameBytes(a, b) {
    if (!a || !b || a.length !== b.length) return false;
    for (var i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
    return true;
  }

  function analyseComponents(manifest) {
    var list = manifest.components.map(function (c) {
      var hasFilter = c.filters && c.filters.length > 0;
      var launcher = (c.kind === 'activity' || c.kind === 'activity-alias') && c.filters.some(function (f) {
        return f.actions.indexOf('android.intent.action.MAIN') >= 0 &&
          f.cats.some(function (k) { return /LAUNCHER/.test(k); });
      });
      var exported = c.exported === null || c.exported === undefined ? hasFilter : !!c.exported;
      return { kind: c.kind, name: c.name, exported: exported, hasFilter: hasFilter, launcher: launcher, permission: c.permission };
    });
    return list;
  }

  function analyse(bytes, fileMeta, hashHex, verifySig) {
    var names = SL.apk.zipNames(bytes);
    var want = function (n) { return /^AndroidManifest\.xml$/.test(n) || /^classes\d*\.dex$/.test(n) || /^META-INF\/[^\/]+\.(RSA|DSA|EC|SF|MF)$/i.test(n); };
    var zip = root.fflate.unzipSync(bytes, { filter: function (f) { return want(f.name); } });
    if (!zip['AndroidManifest.xml']) throw new Error('الملف لا يحتوي AndroidManifest.xml — مش APK صالح');
    var manifestTree = SL.axml.parse(zip['AndroidManifest.xml']);
    var A = SL.axml.attr;
    var app = SL.axml.kids(manifestTree, 'application')[0];
    var sdk = SL.axml.kids(manifestTree, 'uses-sdk')[0];
    var manifest = {
      package: A(manifestTree, 'package') || '',
      versionName: A(manifestTree, 'versionName') || '',
      versionCode: A(manifestTree, 'versionCode'),
      minSdk: sdk ? A(sdk, 'minSdkVersion') : null,
      targetSdk: sdk ? A(sdk, 'targetSdkVersion') : null,
      debuggable: app ? !!A(app, 'debuggable') : false,
      allowBackup: app ? A(app, 'allowBackup') : null,
      permissions: [], components: []
    };
    SL.axml.kids(manifestTree, 'uses-permission').forEach(function (p) {
      manifest.permissions.push({ name: A(p, 'name'), maxSdkVersion: A(p, 'maxSdkVersion') });
    });
    SL.axml.kids(manifestTree, 'uses-permission-sdk-23').forEach(function (p) {
      manifest.permissions.push({ name: A(p, 'name'), maxSdkVersion: A(p, 'maxSdkVersion'), sdk23: true });
    });
    ['activity', 'activity-alias', 'service', 'receiver', 'provider'].forEach(function (kind) {
      SL.axml.kids(app, kind).forEach(function (c) {
        manifest.components.push({
          kind: kind, name: normName(manifest.package, A(c, 'name')), exported: A(c, 'exported'), permission: A(c, 'permission'),
          filters: SL.axml.kids(c, 'intent-filter').map(function (f) {
            return {
              actions: SL.axml.kids(f, 'action').map(function (a) { return A(a, 'name'); }),
              cats: SL.axml.kids(f, 'category').map(function (a) { return A(a, 'name'); })
            };
          })
        });
      });
    });

    var dexList = [];
    Object.keys(zip).filter(function (n) { return /^classes\d*\.dex$/.test(n); }).sort().forEach(function (n) {
      try { var d = SL.dex.parse(zip[n]); d.file = n; dexList.push(d); } catch (e) {}
    });
    var idx = buildIndexes(dexList);

    var fgsTypes = [];
    SL.axml.kids(app, 'service').forEach(function (sv) {
      var ft = A(sv, 'foregroundServiceType');
      if (ft != null) fgsTypes.push(typeof ft === 'number' ? ft : 0);
    });
    var perms = analysePermissions(manifest, idx);
    var FGS_BITS = { FOREGROUND_SERVICE_DATA_SYNC: 0x1, FOREGROUND_SERVICE_MEDIA_PLAYBACK: 0x2, FOREGROUND_SERVICE_PHONE_CALL: 0x4, FOREGROUND_SERVICE_LOCATION: 0x8, FOREGROUND_SERVICE_CONNECTED_DEVICE: 0x10, FOREGROUND_SERVICE_MEDIA_PROJECTION: 0x20, FOREGROUND_SERVICE_CAMERA: 0x40, FOREGROUND_SERVICE_MICROPHONE: 0x80, FOREGROUND_SERVICE_SPECIAL_USE: 0x40000000 };
    perms.list.forEach(function (p) {
      var bit = FGS_BITS[p.short];
      if (!bit) return;
      p.hasRule = true;
      var hit = fgsTypes.some(function (v) { return (v & bit) !== 0; });
      if (hit) { p.used = true; p.evidence = [{ what: 'نوع الخدمة معلن في المانيفست (foregroundServiceType)', count: 1 }]; }
      else { p.used = false; p.evidence = []; }
    });
    var secrets = SL.secrets.collect(idx.strings, function (i) { return idx.stringsByFile[i] || ''; });
    var urls = SL.secrets.urls(idx.strings);
    var sig = analyseSignature(bytes, zip);
    var comps = analyseComponents(manifest);

    return {
      file: { name: fileMeta.name, size: fileMeta.size, sha256: hashHex },
      app: manifest,
      perms: perms.list,
      undeclared: perms.undeclared,
      secrets: secrets,
      urls: urls,
      sig: sig,
      components: comps,
      stats: { dexFiles: dexList.length, strings: idx.strings.length, methodRefs: idx.methods.size, entries: names.length }
    };
  }


  var LEVEL_AR = { dangerous: 'خطرة', special: 'وصول خاص', policy: 'مقيّدة بسياسة', normal: 'عادية', unknown: 'غير معروفة' };

  function finalize(r) {
    var F = [];
    var usedSensitive = r.perms.filter(function (p) { return (p.level === 'dangerous' || p.level === 'special') && p.used; });
    var unusedSensitive = r.perms.filter(function (p) { return (p.level === 'dangerous' || p.level === 'special' || p.level === 'policy') && !p.used && p.hasRule; });
    var unverifiable = r.perms.filter(function (p) { return (p.level === 'dangerous' || p.level === 'special') && !p.hasRule; });
    var highSecrets = r.secrets.filter(function (s) { return s.severity === 'high'; });
    var exportedBad = r.components.filter(function (c) { return c.exported && !c.launcher && !c.permission; });
    var httpUrls = r.urls.filter(function (u) { return u.scheme === 'http' && !/^(localhost|127\.0\.0\.1|0\.0\.0\.0|10\.|192\.168\.)/i.test(u.host); });

    if (r.undeclared.length) {
      F.push({ sev: 'mid', title: 'استدعاءات محتاجة صلاحيات مش معلنة', detail: r.undeclared.map(function (u) { return u.short; }).join('، ') + ' — الكود فيه استدعاءات ليها من غير تصريح في المانيفست.' });
    }
    if (usedSensitive.length) {
      F.push({ sev: 'high', title: 'بيستخدم فعلاً ' + usedSensitive.length + ' صلاحية حساسة', detail: usedSensitive.map(function (p) { return p.group || p.short; }).join('، ') + ' — الكود فيه استدعاءات ليها، مش تصريح على الورق بس.' });
    }
    if (unusedSensitive.length) {
      F.push({ sev: unusedSensitive.length >= 3 ? 'high' : 'mid', title: unusedSensitive.length + ' صلاحية معلنة والكود مش بيستخدمها', detail: 'شكلها خطر في أي فحص سريع، لكن مفيش استدعاء واحد ليها في الكود: ' + unusedSensitive.map(function (p) { return p.short; }).join('، ') });
    }
    if (r.secrets.length) {
      F.push({
        sev: highSecrets.length ? 'high' : 'mid',
        title: r.secrets.length + (r.secrets.length === 1 ? ' سر مكتوب جوه الكود' : ' أسرار مكتوبة جوه الكود'),
        detail: r.secrets.map(function (s) { return s.label; }).filter(function (v, i, a) { return a.indexOf(v) === i; }).join('، ')
      });
    }
    if (r.sig.v1CertBytes && r.sig.certBytes && r.sig.v1FingerprintMismatch) {
      F.push({ sev: 'high', title: 'شهادة v1 مختلفة عن v2/v3', detail: 'ده معناه إن الملف اتعدّل بعد التوقيع أو اتجمّع بمفتاحين مختلفين.' });
    }
    if (r.sig.schemes.indexOf('v2') < 0 && r.sig.schemes.indexOf('v3') < 0) {
      F.push({ sev: 'mid', title: 'التوقيع v1 بس', detail: 'مفيش توقيع v2/v3، فالتعديل على الملف مش بيبان بسهولة على أندرويد 7 وأحدث.' });
    }
    if (r.sig.expired) F.push({ sev: 'mid', title: 'شهادة التوقيع منتهية', detail: 'تاريخ الانتهاء: ' + (r.sig.cert && r.sig.cert.notAfter ? r.sig.cert.notAfter.toISOString().slice(0, 10) : '') });
    if (r.sig.debugCert) F.push({ sev: 'mid', title: 'موقّع بمفتاح تصحيح (debug)', detail: 'مفتاح التصحيح مش للنشر.' });
    if (exportedBad.length) {
      F.push({ sev: exportedBad.length > 3 ? 'mid' : 'low', title: exportedBad.length + ' مكوّن مكشوف لبرامج تانية', detail: exportedBad.map(function (c) { return c.name.split('.').pop(); }).join('، ') + ' — مكشوف من غير صلاحية حماية. عادي لو التطبيق بيشارك حاجة عن قصد، بس يستاهل مراجعة.' });
    }
    if (unverifiable.length) {
      F.push({ sev: 'low', title: unverifiable.length + ' صلاحية معلنة ومفيش استدعاء ظاهر ليها', detail: unverifiable.map(function (p) { return p.short; }).join('، ') + ' — يمكن الكود بيستخدمها بطريقة غير مباشرة، فمش بحسبها لا مستخدمة ولا مهملة.' });
    }
    if (r.app.debuggable) F.push({ sev: 'mid', title: 'التطبيق قابل للتصحيح (debuggable)', detail: 'أي حد عنده الجهاز يقدر يوصل لبيانات التطبيق.' });
    if (httpUrls.length) F.push({ sev: 'low', title: httpUrls.length + ' رابط غير مشفّر (http)', detail: httpUrls.slice(0, 4).map(function (u) { return u.host; }).join('، ') });
    if (!F.length) F.push({ sev: 'low', title: 'مفيش حاجة ملفتة', detail: 'الصلاحيات المستخدمة مطابقة للمعلنة، مفيش أسرار في الكود، والتوقيع سليم.' });

    var order = { high: 0, mid: 1, low: 2 };
    F.sort(function (a, b) { return order[a.sev] - order[b.sev]; });

    var score = 0;
    score += Math.min(24, usedSensitive.length * 6);
    score += Math.min(20, unusedSensitive.length * 2);
    score += Math.min(30, highSecrets.length * 8);
    score += r.undeclared.length ? 8 : 0;
    score += r.sig.v1FingerprintMismatch ? 30 : 0;
    score += (r.sig.schemes.indexOf('v2') < 0 && r.sig.schemes.indexOf('v3') < 0) ? 8 : 0;
    score += r.sig.expired ? 10 : 0;
    score += r.sig.debugCert ? 6 : 0;
    score += Math.min(12, exportedBad.length * 4);
    score += r.app.debuggable ? 6 : 0;
    score = Math.min(100, Math.round(score));
    var label = score >= 60 ? { sev: 'high', ar: 'خطر مرتفع' } : score >= 25 ? { sev: 'mid', ar: 'خطر متوسط' } : { sev: 'low', ar: 'خطر منخفض' };

    r.findings = F;
    r.headline = F.slice(0, 3);
    r.risk = { score: score, label: label.ar, sev: label.sev };
    r.counts = {
      perms: r.perms.length,
      dangerous: r.perms.filter(function (p) { return p.level === 'dangerous'; }).length,
      special: r.perms.filter(function (p) { return p.level === 'special'; }).length,
      policy: r.perms.filter(function (p) { return p.level === 'policy'; }).length,
      normal: r.perms.filter(function (p) { return p.level === 'normal' || p.level === 'unknown'; }).length,
      used: r.perms.filter(function (p) { return p.used; }).length,
      unusedSensitive: unusedSensitive.length,
      unverifiable: unverifiable.length
    };
    return r;
  }

  root.SL = root.SL || {};
  root.SL.finalize = finalize;
  root.SL.LEVEL_AR = LEVEL_AR;

  root.SL.analyze = analyse;
})(typeof globalThis !== 'undefined' ? globalThis : this);
