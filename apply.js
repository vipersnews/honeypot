(() => {
  const form = document.querySelector('#product-interest-form');
  if (!form) return;
  const choice = document.querySelector('#product-choice');
  const goal = document.querySelector('#interest-goal');
  const contactMethod = document.querySelector('#contact-method');
  const timeframe = document.querySelector('#timeframe');
  const message = document.querySelector('#interest-message');
  const labels = { 'everyday-account': 'Everyday Account', 'growth-saver': 'Growth Saver', 'harborline-card': 'Harborline Card' };
  const requested = new URLSearchParams(window.location.search).get('product');
  if (labels[requested]) choice.value = requested;
  document.querySelectorAll('[data-product]').forEach((button) => button.addEventListener('click', () => {
    choice.value = button.dataset.product;
    choice.focus();
  }));
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (!labels[choice.value] || !goal.value || !contactMethod.value || !timeframe.value) { message.textContent = 'Complete each selection to continue.'; return; }
    message.textContent = 'Submitting…';
    try {
      const response = await fetch('/api/product-interest', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ product_id: choice.value, interest_goal: goal.value, contact_method: contactMethod.value, timeframe: timeframe.value, source_path: document.referrer ? new URL(document.referrer).pathname : window.location.pathname }), keepalive: true });
      const result = await response.json().catch(() => ({}));
      if (!response.ok || !result.accepted) throw new Error('Submission was not accepted.');
      message.textContent = `Thanks — your interest in ${labels[choice.value]} was recorded.`;
      form.querySelector('button').disabled = true;
    } catch { message.textContent = 'We couldn’t submit that yet. Please try again.'; }
  });
})();
