(function () {
  'use strict';
  var fileInput = document.getElementById('file');
  var statusCard = document.getElementById('status');
  var statusText = document.getElementById('statusText');
  var spin = document.getElementById('spin');
  var out = document.getElementById('out');
  var errBox = document.getElementById('err');
  var pick = document.getElementById('pick');

  function say(msg) { statusText.textContent = msg; }
  function tick() { return new Promise(function (r) { setTimeout(r, 16); }); }
  function showError(msg) {
    spin.hidden = true;
    statusCard.hidden = true;
    errBox.hidden = false;
    errBox.innerHTML = '<div class="card"><div class="err">' + SL.report.esc(msg) + '</div></div>';
  }

  fileInput.addEventListener('change', function () {
    var f = fileInput.files && fileInput.files[0];
    if (!f) return;
    out.innerHTML = '';
    errBox.hidden = true;
    statusCard.hidden = false;
    spin.hidden = false;
    run(f).catch(function (e) {
      var m = (e && e.message) || '';
      var msg = /zip|manifest|invalid|dex/i.test(m)
        ? 'الملف ده مش APK صالح. اتأكد إنه ملف تطبيق كامل (.apk) مش ملف مضغوط جواه.'
        : 'حصل خطأ وأنا بقرا الملف. جرّب ملف تاني.';
      showError(msg);
    });
  });

  function run(file) {
    say('بقرا الملف (' + Math.round(file.size / 1024) + ' كيلو)…');
    return file.arrayBuffer().then(function (ab) {
      var bytes = new Uint8Array(ab);
      return SL.verify.sha256(bytes).then(function (hash) {
        say('بفكّ المانيفست و classes.dex…');
        return tick().then(function () {
          var result = SL.analyze(bytes, { name: file.name, size: file.size }, hash);
          say('بتأكد من الشهادة والتوقيع…');
          return tick().then(function () {
            return SL.verify.enrich(bytes, result.sig).then(function () {
              SL.finalize(result);
              return result;
            });
          });
        });
      });
    }).then(function (result) {
      statusCard.hidden = true;
      out.innerHTML = SL.report.render(result);
      pick.querySelector('.filebtn').textContent = 'فحص ملف تاني';
      pick.querySelector('.filebtn').appendChild(fileInput);
      out.scrollIntoView({ behavior: 'smooth', block: 'start' });
      return result;
    });
  }

  document.addEventListener('click', function (e) {
    var btn = e.target.closest('[data-copy]');
    if (!btn) return;
    var text = btn.getAttribute('data-copy');
    var done = function () { var old = btn.textContent; btn.textContent = 'اتنسخ'; setTimeout(function () { btn.textContent = old; }, 1200); };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, function () { fallback(text, done); });
    } else fallback(text, done);
  });

  function fallback(text, done) {
    var ta = document.createElement('textarea');
    ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); done(); } catch (e) {}
    document.body.removeChild(ta);
  }
})();
