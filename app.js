(() => {
  const form = document.querySelector('#login-form');
  if (!form) return;
  const username = document.querySelector('#client-id');
  const password = document.querySelector('#passcode');
  const remember = document.querySelector('input[name="remember_device"]');
  const message = document.querySelector('#form-message');
  const showPassword = document.querySelector('.show-password');
  const returnTo = new URLSearchParams(window.location.search).get('return_to');

  showPassword.addEventListener('click', () => {
    password.type = password.type === 'password' ? 'text' : 'password';
    showPassword.textContent = password.type === 'password' ? 'Show' : 'Hide';
  });

  form.addEventListener('submit', (event) => {
    event.preventDefault();
    const value = username.value.trim();
    if (!value) {
      message.textContent = 'Enter your username.';
      username.focus();
      return;
    }
    if (!password.value) {
      message.textContent = 'Enter your password.';
      password.focus();
      return;
    }
    message.textContent = 'Signing you in…';
    fetch('/api/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ client_id: value, passcode: password.value, remember_device: Boolean(remember?.checked), return_to: returnTo }),
    }).then(async (response) => {
      const result = await response.json().catch(() => ({}));
      if (response.status === 400 || response.status === 401) {
        message.textContent = 'We couldn’t sign you in. Please check your details and try again.';
        password.value = '';
        password.focus();
        return;
      }
      if (!response.ok || !result.accepted) throw new Error('Sign-in was not accepted.');
      message.textContent = 'Sign-in complete. Opening your accounts…';
      window.location.href = result.redirect || '/balance';
    }).catch(() => {
      message.textContent = 'We couldn’t sign you in. Please check your details and try again.';
      password.value = '';
      password.focus();
    });
  });
})();
