(() => {
  const $ = (selector) => document.querySelector(selector);
  const transferMessage = $('#transfer-message');
  const tokenMessage = $('#token-message');
  const twoFactorDialog = $('#two-factor-step');
  const reviewButton = $('#review-transfer');

  function sendMetadata(eventType, fieldLengths = {}) {
    if (!window.location.protocol.startsWith('http')) return;
    const clientEventId = globalThis.crypto?.randomUUID?.() || `${Date.now()}-${Math.random().toString(16).slice(2)}`;
    fetch('/api/canary-event', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ event_type: eventType, path: window.location.pathname, client_event_id: clientEventId, field_lengths: fieldLengths }),
      keepalive: true,
    }).catch(() => {});
  }

  $('#review-transfer').addEventListener('click', () => {
    const lengths = {
      recipient_name: $('#recipient-name').value.length,
      bsb: $('#bsb').value.length,
      account_number: $('#account-number').value.length,
      amount: $('#amount').value.length,
    };
    if (!lengths.bsb || !lengths.account_number || !lengths.amount) {
      transferMessage.textContent = 'Enter details to see the flow.';
      return;
    }
    sendMetadata('transfer_review', lengths);
    $('#recipient-name').value = '';
    $('#bsb').value = '';
    $('#account-number').value = '';
    $('#amount').value = '';
    transferMessage.textContent = 'Complete 2FA Verification';
    tokenMessage.textContent = '';
    twoFactorDialog.showModal();
    $('#verification-code').focus();
    sendMetadata('two_factor_prompt_shown');
  });

  $('#close-two-factor').addEventListener('click', () => twoFactorDialog.close());
  twoFactorDialog.addEventListener('close', () => {
    $('#verification-code').value = '';
    reviewButton.focus();
  });

  $('#submit-token').addEventListener('click', () => {
    const tokenLength = $('#verification-code').value.length;
    if (!tokenLength) {
      tokenMessage.textContent = 'Enter our 2FA token to verify';
      return;
    }
    sendMetadata('two_factor_attempt', { verification_code: tokenLength });
    $('#verification-code').value = '';
    tokenMessage.textContent = 'Code not accepted. Re-enter your token.';
  });
})();
