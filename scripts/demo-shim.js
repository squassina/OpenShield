// Loaded only by the public demo, before the app. Answers API calls with a recorded demo workspace.
(() => {
  const demo = JSON.parse(document.getElementById('openshield-demo').textContent);

  // Move every recorded time forward, so the demo network always looks recent.
  const offset = Date.now() - Date.parse(demo.recordedAt);
  const ISO_TIME = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$/;
  const responses = JSON.parse(JSON.stringify(demo.responses), (_key, value) =>
    typeof value === 'string' && ISO_TIME.test(value)
      ? new Date(Date.parse(value) + offset).toISOString()
      : value,
  );

  const english = () => document.documentElement.lang.startsWith('en');
  const json = (body, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

  const audit = (params) => {
    const all = responses['/api/v1/audit'];
    const search = (params.get('search') ?? '').toLowerCase();
    const entries = all.entries.filter(
      (entry) =>
        (!params.get('eventType') || entry.eventType === params.get('eventType')) &&
        (!params.get('category') || entry.eventType.startsWith(params.get('category'))) &&
        (!params.get('outcome') || entry.outcome === params.get('outcome')) &&
        (!params.get('from') || entry.timestamp >= params.get('from')) &&
        (!params.get('to') || entry.timestamp <= params.get('to')) &&
        JSON.stringify(entry).toLowerCase().includes(search),
    );
    return { ...all, entries, totalMatched: entries.length };
  };

  const realFetch = window.fetch.bind(window);
  window.fetch = async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : input, location.href);
    if (url.pathname === '/metrics') return new Response(demo.metrics);
    if (!url.pathname.startsWith('/api/')) return realFetch(input, init);
    if ((init?.method ?? 'GET') !== 'GET') {
      return json(
        {
          error: english()
            ? 'This demo is read-only. Install OpenShield to use this action.'
            : 'Esta demonstração é somente leitura. Instale o OpenShield para usar esta ação.',
        },
        403,
      );
    }
    if (url.pathname === '/api/v1/audit') return json(audit(url.searchParams));
    const body = responses[url.pathname];
    return body ? json(body) : json({ error: 'Not available in the demo.' }, 404);
  };

  // The recorded workspace never changes, so there is nothing to stream.
  window.EventSource = class {
    close() {}
  };

  const banner = document.createElement('a');
  banner.href = 'https://github.com/squassina/OpenShield#readme';
  banner.style.cssText =
    'position:fixed;left:50%;bottom:16px;transform:translateX(-50%);z-index:40;width:max-content;max-width:calc(100vw - 32px);padding:8px 16px;border-radius:999px;' +
    'background:#0f172a;color:#fff;font:500 13px/1.4 system-ui,sans-serif;text-decoration:none;text-align:center;' +
    'box-shadow:0 4px 16px rgb(0 0 0/.25)';
  const label = () => {
    banner.textContent = english()
      ? 'Read-only demo with fictional data. See the code'
      : 'Demonstração somente leitura, com dados fictícios. Ver o código';
  };
  label();
  new MutationObserver(label).observe(document.documentElement, { attributeFilter: ['lang'] });
  document.addEventListener('DOMContentLoaded', () => document.body.append(banner));
})();
