
    (() => {
      'use strict';
      const form = document.getElementById('login-form');
      const accountId = document.getElementById('account-id');
      const secret = document.getElementById('account-secret');
      const reveal = document.getElementById('reveal-secret');
      const submit = document.getElementById('submit');
      const submitLabel = document.getElementById('submit-label');
      const message = document.getElementById('message');
      let submitting = false;

      function redirectToApp() {
        window.location.replace('/');
      }

      function setBusy(busy) {
        submitting = busy;
        accountId.disabled = busy;
        secret.disabled = busy;
        reveal.disabled = busy;
        submit.disabled = busy;
        submit.classList.toggle('loading', busy);
        submitLabel.textContent = busy ? 'Signing in…' : 'Continue to controller';
        form.setAttribute('aria-busy', String(busy));
      }

      function showError(text) {
        message.textContent = text;
        message.classList.add('visible');
        accountId.setAttribute('aria-invalid', 'true');
        secret.setAttribute('aria-invalid', 'true');
      }

      function clearError() {
        message.textContent = '';
        message.classList.remove('visible');
        accountId.removeAttribute('aria-invalid');
        secret.removeAttribute('aria-invalid');
      }

      function errorFrom(response) {
        if (response.status === 401 || response.status === 403) return 'The account ID or secret is incorrect.';
        if (response.status === 429) return 'Too many sign-in attempts. Wait a moment and try again.';
        if (response.status >= 500) return 'The controller is unavailable. Try again shortly.';
        return 'Sign-in failed. Check your credentials and try again.';
      }

      reveal.addEventListener('click', () => {
        const showing = secret.type === 'text';
        secret.type = showing ? 'password' : 'text';
        reveal.classList.toggle('showing', !showing);
        reveal.setAttribute('aria-pressed', String(!showing));
        reveal.setAttribute('aria-label', showing ? 'Show account secret' : 'Hide account secret');
        secret.focus({preventScroll: true});
      });

      form.addEventListener('input', clearError);
      form.addEventListener('submit', async (event) => {
        event.preventDefault();
        if (submitting) return;
        clearError();
        if (!form.reportValidity()) return;
        setBusy(true);
        let refocusSecret = false;
        try {
          const response = await fetch('/auth/login', {
            method: 'POST',
            credentials: 'same-origin',
            headers: {'Content-Type': 'application/json', 'Accept': 'application/json'},
            body: JSON.stringify({account_id: accountId.value.trim(), account_secret: secret.value})
          });
          if (!response.ok) {
            const error = errorFrom(response);
            secret.value = '';
            showError(error);
            refocusSecret = true;
            return;
          }
          redirectToApp();
        } catch (_) {
          secret.value = '';
          showError('Unable to reach the controller. Check your connection and try again.');
          refocusSecret = true;
        } finally {
          setBusy(false);
          if (refocusSecret) secret.focus();
        }
      });

      fetch('/auth/session', {credentials: 'same-origin', headers: {'Accept': 'application/json'}})
        .then((response) => response.ok ? response.json() : null)
        .then((session) => { if (session && session.authenticated === true) redirectToApp(); })
        .catch(() => {});
    })();
  
