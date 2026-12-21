(function () {
    document.querySelectorAll('[data-toggle-password]').forEach(function (btn) {
        btn.addEventListener('click', function () {
            var targetId = btn.getAttribute('data-toggle-password');
            var input = document.getElementById(targetId);
            if (!input) return;
            var showing = input.type === 'text';
            input.type = showing ? 'password' : 'text';
            var eyeOff = btn.querySelector('[data-eye-off]');
            var eyeOn = btn.querySelector('[data-eye-on]');
            if (eyeOff) eyeOff.style.display = showing ? '' : 'none';
            if (eyeOn) eyeOn.style.display = showing ? 'none' : '';
        });
    });

    document.querySelectorAll('form[data-loading-form]').forEach(function (form) {
        form.addEventListener('submit', function () {
            var btn = form.querySelector('button[type="submit"]');
            if (!btn) return;
            btn.disabled = true;
            btn.classList.add('is-loading');
            var label = btn.querySelector('[data-btn-label]');
            var loadingText = btn.getAttribute('data-loading-text');
            if (label && loadingText) label.textContent = loadingText;
        });
    });
})();
