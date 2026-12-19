(function () {
    'use strict';

    function gs(value) {
        return Number(value || 0).toLocaleString('es-PY') + ' Gs.';
    }

    function bindSheet(sheetId, openId) {
        var sheet = document.getElementById(sheetId);
        var open = document.getElementById(openId);
        if (!sheet || !open) return null;
        function close() { sheet.classList.remove('open'); document.body.style.overflow = ''; }
        open.addEventListener('click', function () { sheet.classList.add('open'); document.body.style.overflow = 'hidden'; });
        sheet.addEventListener('click', function (event) { if (event.target === sheet) close(); });
        sheet.querySelectorAll('[data-close-sheet]').forEach(function (btn) { btn.addEventListener('click', close); });
        document.addEventListener('keydown', function (event) { if (event.key === 'Escape') close(); });
        return sheet;
    }

    function lockOnSubmit(form, label) {
        if (!form) return;
        form.addEventListener('submit', function (event) {
            var button = form.querySelector('button[type="submit"]');
            if (form.dataset.sent) { event.preventDefault(); return; }
            form.dataset.sent = '1';
            if (button) { button.disabled = true; button.textContent = label; }
        });
    }

    var deliver = bindSheet('deliverSheet', 'btnDeliver');
    bindSheet('failSheet', 'btnFail');
    bindSheet('liqSheet', 'btnLiquidar');
    var liqClose = document.getElementById('liqClose');
    if (liqClose) liqClose.addEventListener('click', function () { document.getElementById('liqSheet').classList.remove('open'); document.body.style.overflow = ''; });

    var form = document.getElementById('deliverForm');
    if (form) {
        var note = document.getElementById('remainNote');
        var pendingProducts = Number(form.dataset.pendingProducts || 0);
        var pendingDelivery = Number(form.dataset.pendingDelivery || 0);
        var refresh = function () {
            var p = form.querySelector('[name="amountProductos"]');
            var d = form.querySelector('[name="amountDelivery"]');
            var left = (pendingProducts - (p ? Number(p.value || 0) : 0)) + (pendingDelivery - (d ? Number(d.value || 0) : 0));
            if (left > 0) {
                note.textContent = 'Va a quedar pendiente de cobro: ' + gs(left) + '. No se suma a la caja hasta que se cobre.';
                note.classList.remove('rp-hide');
            } else {
                note.classList.add('rp-hide');
            }
        };
        form.addEventListener('input', refresh);
        refresh();
        lockOnSubmit(form, 'Confirmando...');
    }
    lockOnSubmit(document.getElementById('liqForm'), 'Enviando...');
    lockOnSubmit(document.getElementById('arriveForm'), 'Confirmando...');

    var arrivedWa = document.getElementById('btnArrivedWa');
    var arrivedConfirm = document.getElementById('btnArrivedConfirm');
    if (arrivedWa && arrivedConfirm) {
        arrivedConfirm.style.boxShadow = 'none';
        arrivedWa.addEventListener('click', function () {
            arrivedConfirm.scrollIntoView({ behavior: 'smooth', block: 'center' });
            arrivedConfirm.animate([{ transform: 'scale(1)' }, { transform: 'scale(1.03)' }, { transform: 'scale(1)' }], { duration: 700, iterations: 2 });
        });
    }
})();
