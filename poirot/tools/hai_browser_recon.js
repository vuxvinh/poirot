// ============================================================
// HAI BROWSER RECON: đoạn quan sát để dán vào DevTools Console trên hackerone.com trong phiên được phép.
// ============================================================
// Chặn bắt request GraphQL của Hai để hiểu bề mặt API đang dùng.
// Cách dùng: mở trang report → DevTools → Console → dán script sau khi xem mã.

(function() {
  console.log('[HAI RECON] Starting intercept...');

  // Lưu các request bắt được.
  window.__hai_recon = {
    requests: [],
    mutations: new Set(),
    queries: new Set(),
    endpoints: new Set(),
  };

  // Bọc hàm fetch để quan sát.
  const originalFetch = window.fetch;
  window.fetch = async function(...args) {
    const [url, options] = args;
    const urlStr = typeof url === 'string' ? url : url?.url || '';

    // Thu thập yêu cầu GraphQL.
    if (urlStr.includes('graphql') || urlStr.includes('hai') || urlStr.includes('llm') || urlStr.includes('copilot')) {
      let body = null;
      try {
        if (options?.body) {
          body = JSON.parse(options.body);
        }
      } catch(e) {}

      const entry = {
        url: urlStr,
        method: options?.method || 'GET',
        body: body,
        timestamp: new Date().toISOString(),
        operationName: body?.operationName || 'unknown',
      };

      window.__hai_recon.requests.push(entry);

      if (body?.operationName) {
        if (body.query?.includes('mutation')) {
          window.__hai_recon.mutations.add(body.operationName);
        } else {
          window.__hai_recon.queries.add(body.operationName);
        }
      }

      window.__hai_recon.endpoints.add(urlStr);

      console.log(`[HAI RECON] ${entry.method} ${entry.operationName}`, body?.variables || '');
    }

    const response = await originalFetch.apply(this, args);

    // Clone và ghi phản hồi cho các lời gọi GraphQL/Hai.
    if (urlStr.includes('graphql') || urlStr.includes('hai')) {
      const clone = response.clone();
      clone.json().then(data => {
        const lastReq = window.__hai_recon.requests[window.__hai_recon.requests.length - 1];
        if (lastReq) {
          lastReq.response = data;
          // Xem lỗi có thể liên quan quyền; lỗi đơn lẻ chưa chứng minh IDOR.
          if (data?.errors) {
            console.warn(`[HAI RECON] ERROR in ${lastReq.operationName}:`, data.errors);
          }
        }
      }).catch(() => {});
    }

    return response;
  };

  // Quan sát cả XMLHttpRequest.
  const origOpen = XMLHttpRequest.prototype.open;
  const origSend = XMLHttpRequest.prototype.send;

  XMLHttpRequest.prototype.open = function(method, url) {
    this.__hai_url = url;
    this.__hai_method = method;
    return origOpen.apply(this, arguments);
  };

  XMLHttpRequest.prototype.send = function(body) {
    if (this.__hai_url && (this.__hai_url.includes('hai') || this.__hai_url.includes('graphql') || this.__hai_url.includes('llm'))) {
      console.log(`[HAI RECON] XHR ${this.__hai_method} ${this.__hai_url}`);
      window.__hai_recon.endpoints.add(this.__hai_url);
    }
    return origSend.apply(this, arguments);
  };

  // Helper xuất toàn bộ dữ liệu đã bắt.
  window.haiDump = function() {
    console.log('\n========== HAI RECON DUMP ==========');
    console.log('Mutations found:', [...window.__hai_recon.mutations]);
    console.log('Queries found:', [...window.__hai_recon.queries]);
    console.log('Endpoints:', [...window.__hai_recon.endpoints]);
    console.log('Total requests:', window.__hai_recon.requests.length);
    console.log('Full data:', JSON.stringify(window.__hai_recon, null, 2));
    console.log('====================================\n');

    // Sao chép dữ liệu vào clipboard.
    const dump = {
      mutations: [...window.__hai_recon.mutations],
      queries: [...window.__hai_recon.queries],
      endpoints: [...window.__hai_recon.endpoints],
      requests: window.__hai_recon.requests,
    };

    try {
      navigator.clipboard.writeText(JSON.stringify(dump, null, 2));
      console.log('[HAI RECON] Data copied to clipboard!');
    } catch(e) {
      console.log('[HAI RECON] Could not copy to clipboard. Use: copy(JSON.stringify(window.__hai_recon, null, 2))');
    }

    return dump;
  };

  // Helper tìm mã liên quan Hai trong JS bundle.
  window.haiSearchBundles = async function() {
    console.log('[HAI RECON] Searching JS bundles for Hai operations...');
    const scripts = document.querySelectorAll('script[src]');
    const keywords = ['LlmConversation', 'HaiChat', 'Copilot', 'DestroyLlm', 'CreateLlm', 'hai_', 'copilot_', 'llm_message', 'llm_conversation'];

    for (const script of scripts) {
      try {
        const resp = await fetch(script.src);
        const text = await resp.text();

        for (const kw of keywords) {
          if (text.includes(kw)) {
            // Lấy ngữ cảnh quanh từ khóa.
            const idx = text.indexOf(kw);
            const context = text.substring(Math.max(0, idx - 100), idx + 200);
            console.log(`[HAI RECON] Found "${kw}" in ${script.src.split('/').pop()}:`);
            console.log(`  ...${context}...`);
          }
        }
      } catch(e) {
        // CORS chặn đọc thì bỏ qua.
      }
    }
  };

  // Helper hiển thị thành phần Hai bị ẩn ở giao diện; hiện UI không có nghĩa được cấp thêm quyền.
  window.haiRevealUI = function() {
    let revealed = 0;
    document.querySelectorAll('[class*="hidden"], [class*="invisible"], [style*="display: none"], [style*="visibility: hidden"]').forEach(el => {
      const text = el.textContent?.toLowerCase() || '';
      const cls = el.className?.toLowerCase() || '';
      if (text.includes('hai') || text.includes('copilot') || text.includes('llm') || text.includes('ai') ||
          cls.includes('hai') || cls.includes('copilot') || cls.includes('llm')) {
        el.style.display = 'block';
        el.style.visibility = 'visible';
        el.classList.remove('hidden', 'invisible');
        revealed++;
        console.log(`[HAI RECON] Revealed element:`, el);
      }
    });
    console.log(`[HAI RECON] Revealed ${revealed} hidden Hai elements`);
  };

  console.log('[HAI RECON] Intercept active. Commands:');
  console.log('  haiDump()          - Export all captured requests');
  console.log('  haiSearchBundles() - Search JS bundles for Hai code');
  console.log('  haiRevealUI()      - Reveal hidden Hai UI elements');
  console.log('  Now interact with Hai, then run haiDump()');
})();
