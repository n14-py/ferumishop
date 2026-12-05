(function () {
    const $ = (sel, root) => (root || document).querySelector(sel);

    function iconFor(platform) {
        if (platform === 'tiktok') return 'fab fa-tiktok';
        if (platform === 'instagram') return 'fab fa-instagram';
        if (platform === 'facebook') return 'fab fa-facebook-f';
        if (platform === 'youtube') return 'fab fa-youtube';
        return 'fas fa-link';
    }

    function safeUrl(value) {
        try {
            const url = new URL(value);
            return url.protocol === 'https:' || url.protocol === 'http:' ? url.href : '';
        } catch {
            return '';
        }
    }

    function linkAnchor(video) {
        const href = safeUrl(video && video.url);
        if (!href) return null;
        const anchor = document.createElement('a');
        anchor.className = 'drop-go';
        anchor.href = href;
        anchor.target = '_blank';
        anchor.rel = 'noopener noreferrer';
        const icon = document.createElement('i');
        icon.className = iconFor(video.platform);
        icon.setAttribute('aria-hidden', 'true');
        const label = document.createElement('span');
        label.textContent = video.label || 'Enlace';
        anchor.append(icon, label);
        return anchor;
    }

    function fillLinks(container, videos) {
        if (!container) return;
        container.replaceChildren();
        (videos || []).forEach((video) => {
            const anchor = linkAnchor(video);
            if (anchor) container.appendChild(anchor);
        });
    }

    function show(el, on) {
        if (el) el.hidden = !on;
    }

    function showError(message) {
        const box = $('#drop-error');
        if (!box) return;
        box.textContent = message || 'No pudimos enviar el formulario.';
        show(box, true);
        box.focus && box.setAttribute('tabindex', '-1');
        box.focus();
    }

    function clearError() {
        const box = $('#drop-error');
        if (!box) return;
        box.textContent = '';
        show(box, false);
    }

    function showNotice(message) {
        const box = $('#drop-notice');
        if (!box) return;
        if (!message) {
            box.textContent = '';
            show(box, false);
            return;
        }
        box.textContent = message;
        show(box, true);
    }

    function refreshRows(list) {
        const rows = list.querySelectorAll('.drop-video-row');
        const prefix = list.parentElement.getAttribute('data-prefix') || 'enlace';
        rows.forEach((row, index) => {
            const input = row.querySelector('input');
            const remove = row.querySelector('[data-remove-video]');
            const label = row.querySelector('label');
            input.required = index === 0;
            input.id = `${prefix}-${index + 1}`;
            if (remove) remove.hidden = rows.length === 1;
            if (label) {
                label.htmlFor = input.id;
                label.textContent = rows.length > 1 ? `Enlace del video ${index + 1}` : 'Enlace del video';
            }
        });
    }

    document.querySelectorAll('[data-video-box]').forEach((box) => {
        const list = $('[data-video-list]', box);
        const add = $('[data-add-video]', box);
        if (!list || !add) return;
        add.addEventListener('click', () => {
            const first = list.querySelector('.drop-video-row');
            if (!first) return;
            const row = first.cloneNode(true);
            const input = row.querySelector('input');
            input.value = '';
            list.appendChild(row);
            refreshRows(list);
            input.focus();
        });
        list.addEventListener('click', (event) => {
            const button = event.target.closest('[data-remove-video]');
            if (!button || list.querySelectorAll('.drop-video-row').length < 2) return;
            button.closest('.drop-video-row').remove();
            refreshRows(list);
        });
    });

    function cardFor(ticket) {
        const board = $('#drop-board');
        if (!board || !ticket || !ticket.code) return;
        show($('#drop-empty'), false);
        show(board, true);
        let card = Array.from(board.children).find((item) => item.dataset.code === ticket.code);
        if (!card) {
            card = document.createElement('article');
            card.className = 'drop-card';
            card.dataset.code = ticket.code;
            const name = document.createElement('h3');
            const code = document.createElement('p');
            code.className = 'drop-card-code';
            const links = document.createElement('div');
            links.className = 'drop-gos';
            card.append(name, code, links);
            board.prepend(card);
        }
        card.querySelector('h3').textContent = ticket.name || '';
        card.querySelector('.drop-card-code').textContent = ticket.code;
        fillLinks(card.querySelector('.drop-gos'), ticket.videos);
    }

    function showTicket(ticket) {
        if (!ticket) return;
        const name = $('#ticket-name');
        const code = $('#ticket-code');
        const claim = $('#ticket-claim');
        if (name) name.textContent = ticket.name || '';
        if (code) code.textContent = ticket.code || '';
        if (claim) claim.textContent = ticket.claim || '';
        show($('#ticket-claim-box'), Boolean(ticket.claim));
        fillLinks($('#ticket-links'), ticket.videos);
        show($('#drop-ticket'), true);
        show($('#drop-register'), false);
        cardFor(ticket);
        if (code) code.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }

    async function refreshToken() {
        try {
            const response = await fetch('/participardrop-001/formulario', {
                headers: { accept: 'application/json' },
                credentials: 'same-origin'
            });
            const data = await response.json();
            const input = $('#drop-form input[name="formToken"]');
            if (input && data.formToken) input.value = data.formToken;
        } catch {
            /* El próximo envío pide actualizar la página si el token venció. */
        }
    }

    async function submitForm(form) {
        if (form.dataset.pending === '1') return;
        clearError();
        const button = form.querySelector('[type="submit"]');
        const original = button ? button.textContent : '';
        form.dataset.pending = '1';
        if (button) {
            button.disabled = true;
            button.textContent = 'Enviando…';
        }
        const body = {
            nombre: form.nombre ? form.nombre.value : '',
            telefono: form.telefono ? form.telefono.value : '',
            acepto: form.acepto && form.acepto.checked ? '1' : '',
            formToken: form.formToken ? form.formToken.value : '',
            company_website: form.company_website ? form.company_website.value : '',
            codigo: form.codigo ? form.codigo.value : '',
            clave: form.clave ? form.clave.value : '',
            enlaces: Array.from(form.querySelectorAll('input[name="enlaces"]')).map((input) => input.value)
        };
        try {
            const response = await fetch(form.action, {
                method: 'POST',
                headers: { 'content-type': 'application/json', accept: 'application/json' },
                credentials: 'same-origin',
                body: JSON.stringify(body)
            });
            const data = await response.json().catch(() => ({}));
            if (!response.ok || !data.success) {
                showError(data.message || 'No pudimos enviar el formulario.');
                if (response.status === 409) {
                    const back = $('#drop-return');
                    if (back) {
                        back.open = true;
                        const code = $('#drop-codigo');
                        if (code) code.focus();
                    }
                }
                return;
            }
            showNotice(data.notice || '');
            showTicket(data.ticket);
            form.querySelectorAll('input[name="enlaces"]').forEach((input, index) => {
                if (index === 0) input.value = '';
            });
            if (form.id === 'drop-form') {
                form.reset();
                await refreshToken();
            }
        } catch {
            showError('No pudimos enviar. Revisá tu conexión e intentá de nuevo.');
        } finally {
            form.dataset.pending = '';
            if (button) {
                button.disabled = false;
                button.textContent = original;
            }
        }
    }

    document.querySelectorAll('#drop-form, #drop-more-form, #drop-return-form').forEach((form) => {
        form.addEventListener('submit', (event) => {
            event.preventDefault();
            if (typeof form.reportValidity === 'function' && !form.reportValidity()) return;
            submitForm(form);
        });
    });

    const another = $('#drop-another');
    if (another) {
        another.addEventListener('click', async () => {
            const register = $('#drop-register');
            show(register, true);
            await refreshToken();
            const nombre = $('#drop-nombre');
            if (nombre) nombre.focus();
            if (register) register.scrollIntoView({ behavior: 'smooth', block: 'start' });
        });
    }

    document.addEventListener('click', async (event) => {
        const button = event.target.closest('[data-copy]');
        if (!button) return;
        const target = $(button.getAttribute('data-copy'));
        const text = target ? target.textContent.trim() : '';
        const label = button.getAttribute('data-label') || 'Copiar';
        try {
            await navigator.clipboard.writeText(text);
            button.textContent = 'Copiado';
        } catch {
            button.textContent = 'Seleccioná y copiá';
        }
        setTimeout(() => { button.textContent = label; }, 1600);
    });

    const more = $('#drop-more');
    if (more) {
        more.addEventListener('click', async () => {
            const board = $('#drop-board');
            const page = Number(more.dataset.page || '1') + 1;
            more.disabled = true;
            try {
                const response = await fetch(`/participardrop-001/participantes?page=${page}`, {
                    headers: { accept: 'application/json' }
                });
                const data = await response.json();
                (data.participants || []).forEach((person) => {
                    if (Array.from(board.children).some((card) => card.dataset.code === person.code)) return;
                    const card = document.createElement('article');
                    card.className = 'drop-card';
                    card.dataset.code = person.code;
                    const name = document.createElement('h3');
                    name.textContent = person.name || '';
                    const code = document.createElement('p');
                    code.className = 'drop-card-code';
                    code.textContent = person.code || '';
                    const links = document.createElement('div');
                    links.className = 'drop-gos';
                    card.append(name, code, links);
                    fillLinks(links, person.videos);
                    board.appendChild(card);
                });
                if (!data.pages || page >= data.pages) more.hidden = true;
                else {
                    more.dataset.page = String(page);
                    more.disabled = false;
                }
            } catch {
                more.disabled = false;
                showError('No pudimos cargar más participantes.');
            }
        });
    }
})();

(function () {
    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const intro = document.getElementById('drop-intro');
    if (intro && !reduce) {
        let seen = false;
        try { seen = sessionStorage.getItem('ferumi-drop001-intro') === '1'; } catch { seen = false; }
        if (!seen) {
            intro.hidden = false;
            document.body.classList.add('drop-intro-on');
            let closed = false;
            const close = () => {
                if (closed) return;
                closed = true;
                try { sessionStorage.setItem('ferumi-drop001-intro', '1'); } catch { /* la presentación vuelve a mostrarse en este navegador */ }
                intro.classList.add('is-out');
                const finish = () => {
                    intro.hidden = true;
                    document.body.classList.remove('drop-intro-on');
                };
                if (reduce) finish();
                else window.setTimeout(finish, 560);
            };
            const skip = intro.querySelector('[data-intro-skip]');
            if (skip) skip.addEventListener('click', close);
            document.addEventListener('keydown', (event) => {
                if (event.key === 'Escape') close();
            });
            window.setTimeout(close, 2800);
        }
    }

    const nav = document.querySelector('.drop-nav');
    if (nav && 'IntersectionObserver' in window) {
        const links = Array.from(nav.querySelectorAll('a[href^="#"]'));
        const byId = new Map(links.map((link) => [link.getAttribute('href').slice(1), link]));
        const sections = Array.from(byId.keys()).map((id) => document.getElementById(id)).filter(Boolean);
        const watcher = new IntersectionObserver((entries) => {
            entries.forEach((entry) => {
                if (!entry.isIntersecting) return;
                links.forEach((link) => link.classList.remove('is-here'));
                const current = byId.get(entry.target.id);
                if (current) current.classList.add('is-here');
            });
        }, { rootMargin: '-45% 0px -45% 0px', threshold: 0 });
        sections.forEach((section) => watcher.observe(section));
    }

    const marks = document.querySelectorAll('[data-step-mark]');
    const steps = document.querySelectorAll('.drop-step');
    if (marks.length && steps.length && 'IntersectionObserver' in window) {
        const markByStep = new Map(Array.from(marks).map((mark) => [mark.getAttribute('data-step-mark'), mark]));
        const stepWatcher = new IntersectionObserver((entries) => {
            entries.forEach((entry) => {
                if (!entry.isIntersecting) return;
                marks.forEach((mark) => mark.classList.remove('is-now'));
                const mark = markByStep.get(entry.target.getAttribute('data-step'));
                if (mark) mark.classList.add('is-now');
            });
        }, { rootMargin: '-40% 0px -40% 0px', threshold: 0 });
        steps.forEach((step) => stepWatcher.observe(step));
    }

    if (!reduce && 'IntersectionObserver' in window) {
        document.documentElement.classList.add('drop-animate');
        const reveal = new IntersectionObserver((entries) => {
            entries.forEach((entry) => {
                if (!entry.isIntersecting) return;
                entry.target.classList.add('is-in');
                reveal.unobserve(entry.target);
            });
        }, { threshold: 0.2, rootMargin: '0px 0px -8% 0px' });
        document.querySelectorAll('.drop-reveal').forEach((section) => reveal.observe(section));
        window.setTimeout(() => {
            if (document.querySelector('.drop-reveal.is-in')) return;
            document.querySelectorAll('.drop-reveal').forEach((section) => section.classList.add('is-in'));
        }, 1600);
    }
})();
