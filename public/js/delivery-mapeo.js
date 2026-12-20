(function () {
    'use strict';

    function toast(message, ok) {
        var box = document.createElement('div');
        box.setAttribute('role', 'status');
        box.textContent = message;
        box.style.cssText = 'position:fixed;left:50%;bottom:24px;transform:translateX(-50%);z-index:2000;max-width:90vw;padding:12px 20px;border-radius:14px;font-weight:700;font-size:.95rem;color:#fff;box-shadow:0 10px 30px rgba(0,0,0,.25);background:' + (ok ? '#198754' : '#dd518f');
        document.body.appendChild(box);
        setTimeout(function () { box.remove(); }, 3200);
    }

    function copyText(text) {
        if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text);
        return new Promise(function (resolve, reject) {
            var area = document.createElement('textarea');
            area.value = text;
            area.setAttribute('readonly', '');
            area.style.cssText = 'position:fixed;top:0;left:0;opacity:0';
            document.body.appendChild(area);
            area.select();
            var done = false;
            try { done = document.execCommand('copy'); } catch (e) { done = false; }
            area.remove();
            if (done) resolve(); else reject(new Error('copy'));
        });
    }

    document.addEventListener('click', function (event) {
        var button = event.target.closest('[data-copy-mapeo]');
        if (!button || button.disabled) return;
        event.preventDefault();
        button.disabled = true;
        fetch('/admin/delivery/repartidores/' + encodeURIComponent(button.getAttribute('data-copy-mapeo')) + '/mapeo', {
            credentials: 'same-origin',
            headers: { Accept: 'application/json' }
        })
            .then(function (res) { return res.json().then(function (data) { return { res: res, data: data }; }); })
            .then(function (result) {
                if (!result.res.ok || !result.data.ok) throw new Error(result.data.message || 'No se pudo generar el mapeo.');
                if (!result.data.count) { toast('No hay entregas para copiar.', false); return null; }
                return copyText(result.data.text).then(function () { toast('Mapeo copiado correctamente', true); });
            })
            .catch(function (err) { toast(err && err.message && err.message !== 'copy' ? err.message : 'No se pudo copiar. Probá de nuevo.', false); })
            .then(function () { button.disabled = false; });
    });
})();
