// commit-warden landing page effects. Plain JS, no libraries.
// Everything is readable without this file; it only adds motion.
(function () {
  var root = document.documentElement;
  var calm = matchMedia('(prefers-reduced-motion: reduce)').matches;

  // Copy buttons (work even with reduced motion).
  document.querySelectorAll('[data-copy]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var text = document.getElementById(btn.dataset.copy).textContent;
      var out = btn.parentElement.querySelector('.copied');
      navigator.clipboard.writeText(text).then(
        function () { out.textContent = 'Copied'; },
        function () { out.textContent = 'Select and copy'; });
      setTimeout(function () { out.textContent = ''; }, 2000);
    });
  });

  if (calm) return;
  root.classList.add('js');

  // Pointer parallax + scroll-linked rotation, batched into one frame.
  var mx = 0, my = 0, queued = false;
  function paint() {
    queued = false;
    root.style.setProperty('--mx', mx.toFixed(3));
    root.style.setProperty('--my', my.toFixed(3));
    root.style.setProperty('--scroll', Math.round(scrollY));
  }
  function queue() { if (!queued) { queued = true; requestAnimationFrame(paint); } }
  addEventListener('pointermove', function (e) {
    if (e.pointerType !== 'mouse') return;
    mx = e.clientX / innerWidth * 2 - 1;
    my = e.clientY / innerHeight * 2 - 1;
    queue();
  }, { passive: true });
  addEventListener('scroll', queue, { passive: true });

  // 3D tilt on the door cards, following the mouse.
  document.querySelectorAll('[data-tilt]').forEach(function (card) {
    card.addEventListener('pointermove', function (e) {
      if (e.pointerType !== 'mouse') return;
      var r = card.getBoundingClientRect();
      var x = (e.clientX - r.left) / r.width - 0.5;
      var y = (e.clientY - r.top) / r.height - 0.5;
      card.style.setProperty('--ry', (x * 14).toFixed(2) + 'deg');
      card.style.setProperty('--rx', (y * -14).toFixed(2) + 'deg');
    });
    card.addEventListener('pointerleave', function () {
      card.style.setProperty('--ry', '0deg');
      card.style.setProperty('--rx', '0deg');
    });
  });

  // Count numbers up from 0 when they scroll in.
  function countUp(el) {
    var to = +el.dataset.to, start = performance.now(), dur = 1400;
    if (!to) return;
    (function step(now) {
      var t = Math.min(1, (now - start) / dur);
      el.textContent = Math.round(to * (1 - Math.pow(1 - t, 3)));
      if (t < 1) requestAnimationFrame(step);
    })(start);
  }

  // The terminal types its real output: commands letter by letter, results line by line.
  var term = document.getElementById('term');
  var lines = Array.prototype.slice.call(term.querySelectorAll('.l'));
  var saved = lines.map(function (l) { return l.innerHTML; });
  lines.forEach(function (l) { l.innerHTML = ''; l.hidden = true; });
  var caret = document.createElement('span');
  caret.className = 'caret';
  function typeTerminal() {
    var i = 0;
    function next() {
      if (i >= lines.length) { lines[lines.length - 1].appendChild(caret); return; }
      var line = lines[i], html = saved[i];
      line.hidden = false;
      if (line.classList.contains('cmd')) {
        var text = line.dataset.text || html, n = 0;
        (function key() {
          line.textContent = text.slice(0, ++n);
          line.appendChild(caret);
          if (n < text.length) setTimeout(key, 28 + Math.random() * 40);
          else { i++; setTimeout(next, 420); }
        })();
      } else {
        line.innerHTML = html;
        i++;
        setTimeout(next, line.querySelector('.bad') ? 260 : 140);
      }
    }
    next();
  }

  // Reveal on scroll, and start each effect the first time it is seen.
  var seen = new IntersectionObserver(function (entries) {
    entries.forEach(function (e) {
      if (!e.isIntersecting) return;
      var el = e.target;
      seen.unobserve(el);
      if (el === term) typeTerminal();
      else if (el.classList.contains('count')) countUp(el);
      else el.classList.add('in');
    });
  }, { threshold: 0.2 });
  document.querySelectorAll('.reveal, .count').forEach(function (el) { seen.observe(el); });
  seen.observe(term);
})();
