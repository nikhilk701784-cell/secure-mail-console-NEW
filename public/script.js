document.addEventListener('DOMContentLoaded', async () => {
    const passwordGate = document.getElementById('password-gate');
    const mainApp = document.getElementById('main-app');
    const gateForm = document.getElementById('gate-form');
    const gatePassword = document.getElementById('gate-password');
    const gateError = document.getElementById('gate-error');
    const gateSubmitBtn = document.getElementById('gate-submit-btn');
    const toggleGatePassword = document.getElementById('toggle-gate-password');

    const dashboardEmail = document.getElementById('dashboard-email');
    const dashboardPassword = document.getElementById('dashboard-password');
    const togglePasswordBtn = document.getElementById('toggle-password');
    const senderName = document.getElementById('sender-name');
    const subject = document.getElementById('subject');
    const messageBody = document.getElementById('message-body');
    const fileAttachment = document.getElementById('file-attachment');
    const attachFileBtn = document.getElementById('attach-file-btn');
    const attachedFilesList = document.getElementById('attached-files-list');

    const turnstileContainer = document.getElementById('turnstile-container');
    const localProtectionNote = document.getElementById('local-protection-note');

    const recipientsInput = document.getElementById('recipients-input');
    const detectedCount = document.getElementById('detected-count');
    const emailValidationError = document.getElementById('email-validation-error');

    const statTotal = document.getElementById('stat-total');
    const statSent = document.getElementById('stat-sent');
    const statFailed = document.getElementById('stat-failed');
    const statRemaining = document.getElementById('stat-remaining');
    const progressBar = document.getElementById('progress-bar');
    const statusIcon = document.getElementById('status-icon');
    const statusText = document.getElementById('status-text');

    const sendBtn = document.getElementById('send-btn');
    const stopBtn = document.getElementById('stop-btn');

    let attachedFiles = [];
    let extractedEmails = [];
    let isSending = false;
    let stopRequested = false;
    let turnstileEnabled = false;

    function getSessionToken() {
        return sessionStorage.getItem('sessionToken') || '';
    }

    function showGate() {
        sessionStorage.removeItem('sessionToken');
        passwordGate.classList.remove('hidden', 'gate-unlocked');
        mainApp.classList.add('hidden');
    }

    function showDashboard() {
        passwordGate.classList.add('hidden');
        mainApp.classList.remove('hidden');
    }

    async function safeJsonRequest(url, options = {}) {
        const response = await fetch(url, options);
        const text = await response.text();
        let data = null;

        try {
            data = text ? JSON.parse(text) : {};
        } catch {
            data = null;
        }

        if (data === null) {
            if (response.status === 404) {
                throw new Error('Backend API not found (HTTP 404). Deploy with Node.js, Vercel, or Cloudflare Workers — static-only hosting cannot run SMTP.');
            }
            throw new Error(`Unexpected server response (HTTP ${response.status}).`);
        }

        return { ok: response.ok, status: response.status, data };
    }

    // Load config (Turnstile optional flag)
    try {
        const { ok, data: cfg } = await safeJsonRequest('api/config');
        if (ok) {
            turnstileEnabled = Boolean(cfg.turnstileEnabled && cfg.turnstileSiteKey);
            if (turnstileEnabled) {
                const widget = document.createElement('div');
                widget.className = 'cf-turnstile';
                widget.setAttribute('data-sitekey', cfg.turnstileSiteKey);
                widget.setAttribute('data-theme', 'light');
                turnstileContainer.appendChild(widget);

                const script = document.createElement('script');
                script.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js';
                script.async = true;
                script.defer = true;
                document.body.appendChild(script);
            } else {
                localProtectionNote.classList.remove('hidden');
            }
        }
    } catch {
        localProtectionNote.classList.remove('hidden');
    }

    if (getSessionToken()) {
        showDashboard();
    } else {
        showGate();
    }

    toggleGatePassword.addEventListener('click', () => {
        const type = gatePassword.getAttribute('type') === 'password' ? 'text' : 'password';
        gatePassword.setAttribute('type', type);
        toggleGatePassword.innerHTML = type === 'password'
            ? '<i class="fa-regular fa-eye"></i>'
            : '<i class="fa-regular fa-eye-slash"></i>';
    });

    gateForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        const password = gatePassword.value.trim();
        if (!password) return;

        gateSubmitBtn.disabled = true;
        gateSubmitBtn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Verifying...';
        gateError.classList.add('hidden');

        try {
            const { ok, data: result } = await safeJsonRequest('api/auth', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ password })
            });

            if (ok && result.success && result.token) {
                sessionStorage.setItem('sessionToken', result.token);
                passwordGate.classList.add('gate-unlocked');
                setTimeout(showDashboard, 550);
            } else {
                gateError.querySelector('span').textContent = result.message || 'Incorrect password';
                gateError.classList.remove('hidden');
                gatePassword.value = '';
                gatePassword.focus();
            }
        } catch (err) {
            gateError.querySelector('span').textContent = err?.message || 'Connection error. Try again.';
            gateError.classList.remove('hidden');
        } finally {
            gateSubmitBtn.disabled = false;
            gateSubmitBtn.innerHTML = '<i class="fa-solid fa-arrow-right-to-bracket"></i> Enter';
        }
    });

    togglePasswordBtn.addEventListener('click', () => {
        const type = dashboardPassword.getAttribute('type') === 'password' ? 'text' : 'password';
        dashboardPassword.setAttribute('type', type);
        togglePasswordBtn.innerHTML = type === 'password'
            ? '<i class="fa-regular fa-eye"></i>'
            : '<i class="fa-regular fa-eye-slash"></i>';
    });

    attachFileBtn.addEventListener('click', () => {
        fileAttachment.click();
    });

    function renderAttachedFiles() {
        attachedFilesList.innerHTML = '';

        attachedFiles.forEach((file, index) => {
            const chip = document.createElement('span');
            chip.className = 'file-chip';

            const fileIcon = document.createElement('i');
            fileIcon.className = 'fa-regular fa-file';

            const nameSpan = document.createElement('span');
            nameSpan.textContent = file.name;

            const sizeSpan = document.createElement('span');
            sizeSpan.style.color = 'var(--text-muted)';
            sizeSpan.style.fontSize = '0.75rem';
            sizeSpan.textContent = `(${(file.size / 1024).toFixed(1)} KB)`;

            const removeBtn = document.createElement('i');
            removeBtn.className = 'fa-solid fa-xmark remove-file-btn';
            removeBtn.title = 'Remove';
            removeBtn.addEventListener('click', () => {
                attachedFiles.splice(index, 1);
                renderAttachedFiles();
            });

            chip.append(fileIcon, nameSpan, sizeSpan, removeBtn);
            attachedFilesList.appendChild(chip);
        });
    }

    fileAttachment.addEventListener('change', () => {
        if (fileAttachment.files && fileAttachment.files.length > 0) {
            Array.from(fileAttachment.files).forEach((f) => {
                if (!attachedFiles.some((existing) => existing.name === f.name && existing.size === f.size)) {
                    attachedFiles.push(f);
                }
            });
            renderAttachedFiles();
            fileAttachment.value = '';
        }
    });

    function readFileAsBase64(file) {
        return new Promise((resolve, reject) => {
            const reader = new FileReader();
            reader.onload = () => {
                const resultStr = String(reader.result || '');
                const base64 = resultStr.includes(',') ? resultStr.split(',')[1] : resultStr;
                resolve({
                    filename: file.name,
                    contentType: file.type || 'application/octet-stream',
                    content: base64
                });
            };
            reader.onerror = () => reject(new Error(`Failed to read file ${file.name}`));
            reader.readAsDataURL(file);
        });
    }

    function extractEmails() {
        const text = recipientsInput.value;
        if (!text.trim()) {
            extractedEmails = [];
            detectedCount.textContent = '0 found';
            return;
        }

        const emailRegex = /([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/gi;
        const matches = text.match(emailRegex) || [];
        extractedEmails = [...new Set(matches.map((e) => e.toLowerCase()))];
        detectedCount.textContent = `${extractedEmails.length} found`;

        if (extractedEmails.length > 0) {
            emailValidationError.classList.add('hidden');
        }
    }

    recipientsInput.addEventListener('input', extractEmails);

    async function apiPost(url, payload) {
        const res = await safeJsonRequest(url, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'x-session-token': getSessionToken()
            },
            body: JSON.stringify(payload)
        });
        if (res.status === 401 && res.data.message?.includes('Unauthorized')) {
            showGate();
        }
        return res;
    }

    sendBtn.addEventListener('click', async () => {
        if (isSending) return;

        if (!dashboardEmail.value.trim()) return alert('Please enter your Gmail.');
        if (!dashboardPassword.value.trim()) return alert('Please enter your App Password.');
        if (!senderName.value.trim()) return alert('Please enter a Sender Name.');
        if (!subject.value.trim()) return alert('Please enter a Subject.');
        if (!messageBody.value.trim()) return alert('Please enter a Message Body.');
        if (extractedEmails.length === 0) {
            emailValidationError.classList.remove('hidden');
            return;
        }

        let turnstileResponse = '';
        if (turnstileEnabled) {
            turnstileResponse = document.querySelector('[name="cf-turnstile-response"]')?.value || '';
            if (!turnstileResponse) {
                alert('Please complete the spam protection check.');
                return;
            }
        }

        if (attachedFiles.length > 0) {
            const totalBytes = attachedFiles.reduce((sum, f) => sum + f.size, 0);
            if (totalBytes > 25 * 1024 * 1024) {
                alert('Total attachments exceed the 25MB limit allowed by Gmail. Please remove some files.');
                return;
            }
        }

        const emailVal = dashboardEmail.value.trim();
        const appPasswordVal = dashboardPassword.value.trim();

        sendBtn.disabled = true;
        sendBtn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Verifying...';

        try {
            const verifyRes = await apiPost('api/verify', {
                email: emailVal,
                appPassword: appPasswordVal,
                cfToken: turnstileResponse
            });

            if (verifyRes.status === 401 && verifyRes.data.message?.includes('Unauthorized')) {
                showGate();
                return;
            }

            if (!verifyRes.ok || !verifyRes.data.success) {
                alert(verifyRes.data.message || 'SMTP verification failed.');
                sendBtn.disabled = false;
                sendBtn.innerHTML = '<i class="fa-solid fa-paper-plane"></i> Send All';
                try { window.turnstile?.reset(); } catch { }
                return;
            }

            startSendingUI(extractedEmails.length);

            let preparedAttachments = [];
            if (attachedFiles.length > 0) {
                updateProgressUI(0, 0, extractedEmails.length, 'Encoding attachments...');
                preparedAttachments = await Promise.all(attachedFiles.map(readFileAsBase64));
            }

            const chunkSize = 10;
            let sentCount = 0;
            let failedCount = 0;

            for (let i = 0; i < extractedEmails.length; i += chunkSize) {
                if (stopRequested) break;

                const chunk = extractedEmails.slice(i, i + chunkSize);
                updateProgressUI(
                    sentCount,
                    failedCount,
                    extractedEmails.length,
                    `Sending batch ${Math.floor(i / chunkSize) + 1}...`
                );

                try {
                    const batchRes = await apiPost('api/send-batch', {
                        email: emailVal,
                        appPassword: appPasswordVal,
                        senderName: senderName.value.trim(),
                        subject: subject.value.trim(),
                        messageBody: messageBody.value.trim(),
                        recipients: chunk,
                        cfToken: turnstileResponse,
                        attachments: preparedAttachments
                    });

                    if (batchRes.ok && batchRes.data.success) {
                        sentCount += batchRes.data.results.sent;
                        failedCount += batchRes.data.results.failed;
                        if (batchRes.data.stopped) {
                            stopRequested = true;
                        }
                    } else {
                        failedCount += chunk.length;
                    }
                } catch {
                    failedCount += chunk.length;
                }

                updateProgressUI(sentCount, failedCount, extractedEmails.length);
                if (!stopRequested) {
                    await new Promise((res) => setTimeout(res, 200));
                }
            }

            isSending = false;
            if (stopRequested) {
                statusIcon.className = 'fa-solid fa-circle-stop text-danger';
                statusText.textContent = 'Stopped by user.';
            } else {
                statusIcon.className = 'fa-solid fa-circle-check text-success';
                statusText.textContent = failedCount > 0
                    ? `Completed (${sentCount} sent, ${failedCount} failed).`
                    : 'Completed successfully!';
            }
            finishSendingUI();
        } catch (err) {
            alert(err?.message || 'Failed to connect to server.');
            isSending = false;
            finishSendingUI();
        } finally {
            if (!isSending) {
                sendBtn.disabled = false;
                sendBtn.innerHTML = '<i class="fa-solid fa-paper-plane"></i> Send All';
            }
            try { window.turnstile?.reset(); } catch { }
        }
    });

    stopBtn.addEventListener('click', async () => {
        stopRequested = true;
        statusIcon.className = 'fa-solid fa-spinner fa-spin text-warning';
        statusText.textContent = 'Stopping... waiting for current email...';
        stopBtn.disabled = true;
        try {
            await apiPost('api/stop', {});
        } catch { }
    });

    function startSendingUI(total) {
        isSending = true;
        stopRequested = false;
        statTotal.textContent = total;
        statSent.textContent = '0';
        statFailed.textContent = '0';
        statRemaining.textContent = total;
        progressBar.style.width = '0%';

        statusIcon.className = 'fa-solid fa-circle-notch fa-spin text-primary';
        statusText.textContent = 'Sending emails...';

        sendBtn.classList.add('hidden');
        stopBtn.classList.remove('hidden');
        stopBtn.disabled = false;
        setInputState(true);
    }

    function updateProgressUI(sentCount, failedCount, total, customText) {
        statSent.textContent = sentCount;
        statFailed.textContent = failedCount;
        statRemaining.textContent = Math.max(0, total - (sentCount + failedCount));

        const percentage = total > 0 ? Math.round(((sentCount + failedCount) / total) * 100) : 0;
        progressBar.style.width = `${percentage}%`;

        if (customText && isSending && !stopRequested) {
            statusText.textContent = customText;
        }
    }

    function finishSendingUI() {
        sendBtn.classList.remove('hidden');
        stopBtn.classList.add('hidden');
        setInputState(false);
    }

    function setInputState(disabled) {
        dashboardEmail.disabled = disabled;
        dashboardPassword.disabled = disabled;
        senderName.disabled = disabled;
        subject.disabled = disabled;
        messageBody.disabled = disabled;
        recipientsInput.disabled = disabled;
        attachFileBtn.disabled = disabled;
    }
});
