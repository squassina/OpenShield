/**
 * In-memory OpenWrt, OPNsense, MikroTik, Pi-hole, AdGuard Home and Technitium behind a fake `fetch`.
 * Hosts that were not added are refused, so a test can never reach a real network.
 */
export type FakeKind = 'openwrt' | 'opnsense' | 'mikrotik' | 'pihole' | 'adguard' | 'technitium';

/** `timeout_after_apply`: reads work, but a change is applied and its reply is lost. */
export type FakeMode = 'online' | 'offline' | 'timeout_after_apply';

export interface FakeCall {
  method: string;
  path: string;
  body: any;
  /** True when the request can change a rule. */
  write: boolean;
}

interface Reply {
  status?: number;
  json?: unknown;
  write?: boolean;
}

const timeout = () => new DOMException('This operation was aborted', 'AbortError');

export class FakeGateway {
  mode: FakeMode = 'online';
  calls: FakeCall[] = [];
  /** Replaces the reply of matching requests, for HTTP errors and malformed data. */
  override?: (path: string, method: string, body: any) => { status?: number; json?: unknown } | undefined;

  /** OpenWrt: `null` means that the `inet openshield` table does not exist. */
  nftRules: Array<{ chain: string; handle: number; ip: string; comment: string }> | null = null;
  uciSections = new Set<string>();
  /** Saved rules that the running OpenWrt firewall has loaded. */
  fw4Sections = new Set<string>();
  /** OPNsense alias `openshield_blocked`. */
  alias = new Set<string>();
  /** OPNsense rules, as `search_rule` of version 26.7 returns them. */
  opnsenseRules: Array<Record<string, unknown>> = [
    {
      enabled: '1', action: 'block', quick: '1', direction: 'in', ipprotocol: 'inet46', protocol: 'any',
      source_net: 'openshield_blocked', source_not: '0', destination_net: 'any',
    },
  ];
  /** Open IPv6 connections on OPNsense. */
  opnsenseStates: Array<{ id: string; ip: string }> = [];
  /** Filters for which OPNsense ended open connections. Like the real one, it removes the colons. */
  killedStates: string[] = [];
  /** MikroTik raw rules in order, by IP version. The first IPv4 rule is the one that RouterOS adds for FastTrack. */
  mikrotikRules: Record<'ip' | 'ipv6', Array<Record<string, string>>> = { ip: [{ '.id': '*1', dynamic: 'true' }], ipv6: [] };
  /** Pi-hole exact rules by `deny/<domain>` or `allow/<domain>`. */
  piholeRules = new Map<string, { enabled: boolean; comment: string }>();
  /** Open Pi-hole sessions. Like a real Pi-hole, it allows 16 and refuses requests without one. */
  piholeSessions = new Set<string>();
  piholePassword = 'secret';
  piholeQueries: unknown[] = [];
  adguardRules: string[] = [];
  adguardQueries: unknown[] = [];
  technitiumBlocked = new Set<string>();
  technitiumAllowed = new Set<string>();

  private nextHandle = 1;
  private nextSession = 1;
  readonly kind: FakeKind;

  constructor(kind: FakeKind) {
    this.kind = kind;
  }

  get writes(): FakeCall[] {
    return this.calls.filter((call) => call.write);
  }

  async handle(url: URL, init: RequestInit = {}): Promise<Response> {
    const method = init.method ?? 'GET';
    const path = url.pathname;
    const body = init.body ? JSON.parse(String(init.body)) : undefined;
    const call: FakeCall = { method, path, body, write: false };
    this.calls.push(call);
    if (this.mode === 'offline') throw new TypeError('fetch failed');

    const forced = this.override?.(path, method, body);
    const reply: Reply = forced ?? this[this.kind](method, url, body, new Headers(init.headers));
    call.write = reply.write ?? false;
    if (call.write && this.mode === 'timeout_after_apply') throw timeout();

    const status = reply.status ?? 200;
    return new Response(status === 204 ? null : JSON.stringify(reply.json ?? {}), { status });
  }

  private openwrt(_method: string, _url: URL, body: any): Reply {
    const [session, object, action, args] = body.params;
    const ok = (data: unknown, write = false): Reply => ({ json: { result: [0, data] }, write });
    if (object === 'session' && action === 'login') return ok({ ubus_rpc_session: 'fake-session' });
    if (session !== 'fake-session') return { json: { result: [6] } };
    if (object === 'system' || object === 'network.interface') return ok({});
    if (object !== 'file' || action !== 'exec') return { json: { result: [3] } };

    const params: string[] = args.params;
    const text = params.join(' ');
    const missing = { code: 1, stdout: '', stderr: 'Error: No such file or directory' };

    if (args.command === 'nft') {
      if (text === 'add table inet openshield') {
        this.nftRules ??= [];
        return ok({ code: 0 }, true);
      }
      if (text === 'list table inet fw4') {
        const rules = [...this.fw4Sections].map((name) => `    counter drop comment "!fw4: ${name}"\n`);
        return ok({ code: 0, stdout: `table inet fw4 {\n${rules.join('')}}\n` });
      }
      if (!this.nftRules) return ok(missing);
      if (text === '-a list table inet openshield') {
        const chains = ['input', 'forward'].map((chain) => {
          const rules = this.nftRules!
            .filter((rule) => rule.chain === chain)
            .map((r) => `    ip saddr ${r.ip} counter drop comment "${r.comment}" # handle ${r.handle}\n`);
          return `  chain ${chain} {\n${rules.join('')}  }\n`;
        });
        return ok({ code: 0, stdout: `table inet openshield {\n${chains.join('')}}\n` });
      }
      if (text.startsWith('add chain inet openshield ')) return ok({ code: 0 }, true);
      if (text.startsWith('add rule inet openshield ')) {
        this.nftRules.push({
          chain: params[4],
          handle: this.nextHandle++,
          ip: params[params.indexOf('saddr') + 1],
          comment: params[params.indexOf('comment') + 1].replaceAll('"', ''),
        });
        return ok({ code: 0 }, true);
      }
      if (text.startsWith('delete rule inet openshield ')) {
        const before = this.nftRules.length;
        this.nftRules = this.nftRules.filter((r) => !(r.chain === params[4] && r.handle === Number(params[6])));
        return this.nftRules.length < before ? ok({ code: 0 }, true) : ok(missing);
      }
    }

    if (args.command === 'uci') {
      const notFound = { code: 1, stderr: 'uci: Entry not found\n' };
      const [action, target = ''] = params.filter((param) => !param.startsWith('-'));
      const section = target.split(/[.=]/)[1];
      if (action === 'set') {
        this.uciSections.add(section);
        return ok({ code: 0 }, true);
      }
      if (action === 'commit') return ok({ code: 0 }, true);
      if (action === 'delete') return this.uciSections.delete(section) ? ok({ code: 0 }, true) : ok(notFound);
      if (action === 'get' || action === 'show') {
        return this.uciSections.has(section) ? ok({ code: 0, stdout: `${target}=rule\n` }) : ok(notFound);
      }
    }

    if (args.command === '/etc/init.d/firewall') {
      this.fw4Sections = new Set(this.uciSections);
      return ok({ code: 0 }, true);
    }
    throw new Error(`Fake OpenWrt does not support: ${args.command} ${text}`);
  }

  private opnsense(_method: string, url: URL, body: any, headers: Headers): Reply {
    if (!headers.has('authorization')) return { status: 401, json: { status: 401, message: 'Authentication Failed' } };
    const [, stateId] = url.pathname.match(/^\/api\/diagnostics\/firewall\/del_state\/(.+)$/) ?? [];
    if (stateId) {
      this.opnsenseStates = this.opnsenseStates.filter((state) => state.id !== stateId);
      return { json: { result: 'killed 1 states' } };
    }
    switch (url.pathname) {
      case '/api/firewall/alias_util/add/openshield_blocked':
        this.alias.add(body.address);
        return { json: { status: 'done' }, write: true };
      case '/api/firewall/alias_util/delete/openshield_blocked':
        this.alias.delete(body.address);
        return { json: { status: 'done' }, write: true };
      case '/api/firewall/alias_util/list/openshield_blocked':
        return { json: { total: this.alias.size, rows: [...this.alias].map((ip) => ({ ip })) } };
      case '/api/firewall/filter/apply':
        return { json: { status: 'OK\n\n' } };
      case '/api/firewall/filter/search_rule':
        return { json: { total: this.opnsenseRules.length, rows: this.opnsenseRules } };
      case '/api/diagnostics/firewall/query_states': {
        const states = this.opnsenseStates.filter((state) => state.ip === body.searchPhrase);
        return { json: { total: states.length, rows: states.slice(0, body.rowCount) } };
      }
      case '/api/diagnostics/firewall/kill_states':
        this.killedStates.push(body.filter.replaceAll(':', ''));
        return { json: { result: 'ok', dropped_states: 1 } };
      default:
        return { status: 404 };
    }
  }

  private mikrotik(method: string, url: URL, body: any, headers: Headers): Reply {
    if (url.pathname.startsWith('/rest/') && !headers.has('authorization')) return { status: 401, json: { error: 401 } };
    if (url.pathname === '/rest/system/resource') return { json: { version: '7.25.3' } };
    const match = url.pathname.match(/^\/rest\/(ip|ipv6)\/firewall\/raw(?:\/(.+))?$/);
    if (!match) return { status: 404 };
    const rules = this.mikrotikRules[match[1] as 'ip' | 'ipv6'];
    if (method === 'GET') {
      const comment = url.searchParams.get('comment');
      return { json: comment === null ? rules : rules.filter((rule) => rule.comment === comment) };
    }
    if (method === 'PUT') {
      const { 'place-before': before, ...rule } = body;
      const index = before ? rules.findIndex((other) => other['.id'] === before) : rules.length;
      if (index < 0) return { status: 500, json: { detail: "item referred by 'place-before' does not exist (11)" } };
      rules.splice(index, 0, { '.id': `*A${this.nextHandle++}`, dynamic: 'false', invalid: 'false', ...rule });
      return { status: 201, json: rules[index], write: true };
    }
    const index = rules.findIndex((rule) => rule['.id'] === decodeURIComponent(match[2] ?? ''));
    if (index < 0) return { status: 404, json: { error: 404, message: 'Not Found' } };
    rules.splice(index, 1);
    return { status: 204, write: true };
  }

  private pihole(method: string, url: URL, body: any, headers: Headers): Reply {
    const sid = headers.get('x-ftl-sid') ?? '';
    if (url.pathname === '/api/auth' && method === 'POST') {
      if (body.password !== this.piholePassword) {
        return { status: 401, json: { session: { valid: false, sid: null, message: 'password incorrect' } } };
      }
      if (this.piholeSessions.size >= 16) {
        return { status: 429, json: { error: { key: 'api_seats_exceeded', message: 'API seats exceeded' } } };
      }
      const newSid = `sid-${this.nextSession++}`;
      this.piholeSessions.add(newSid);
      return { json: { session: { valid: true, sid: newSid } } };
    }
    if (!this.piholeSessions.has(sid)) return { status: 401, json: { error: { key: 'unauthorized' } } };
    if (url.pathname === '/api/auth') {
      this.piholeSessions.delete(sid);
      return { status: 204 };
    }
    if (url.pathname === '/api/stats/summary') return { json: { queries: { total: 2, blocked: 1 } } };
    if (url.pathname === '/api/queries') return { json: { queries: this.piholeQueries } };
    const match = url.pathname.match(/^\/api\/domains\/(deny|allow)\/exact(?:\/(.+))?$/);
    if (!match) return { status: 404 };
    const type = match[1];
    const key = `${type}/${decodeURIComponent(match[2] ?? body?.domain ?? '')}`;
    const rule = this.piholeRules.get(key);

    if (method === 'GET') {
      return { json: { domains: rule ? [{ domain: key.slice(type.length + 1), type, kind: 'exact', ...rule }] : [] } };
    }
    if (method === 'DELETE') {
      return this.piholeRules.delete(key) ? { status: 204, write: true } : { status: 404 };
    }
    if (rule) {
      return { status: 201, json: { processed: { success: [], errors: [{ item: body.domain, error: 'UNIQUE constraint failed' }] } } };
    }
    this.piholeRules.set(key, { enabled: body.enabled, comment: body.comment });
    return { status: 201, json: { processed: { success: [{ item: body.domain }], errors: [] } }, write: true };
  }

  private adguard(_method: string, url: URL, body: any, headers: Headers): Reply {
    if (!headers.has('authorization')) return { status: 401 };
    if (url.pathname === '/control/status') return { json: { running: true, version: 'v0' } };
    if (url.pathname === '/control/querylog') return { json: { data: this.adguardQueries } };
    if (url.pathname === '/control/filtering/status') return { json: { enabled: true, user_rules: this.adguardRules } };
    if (url.pathname === '/control/filtering/set_rules') {
      this.adguardRules = body.rules;
      return { write: true };
    }
    return { status: 404 };
  }

  private technitium(_method: string, url: URL): Reply {
    const match = url.pathname.match(/^\/api\/(blocked|allowed)\/(list|add|delete)$/);
    if (!match) return { status: 404 };
    if (!url.searchParams.get('token')) return { json: { status: 'invalid-token', errorMessage: 'Invalid token or session expired.' } };
    const zones = match[1] === 'blocked' ? this.technitiumBlocked : this.technitiumAllowed;
    const domain = url.searchParams.get('domain') ?? '';
    if (match[2] === 'list') {
      const records = zones.has(domain) ? [{ name: domain }] : [];
      return { json: { status: 'ok', response: { domain, zones: [], records } } };
    }
    if (match[2] === 'add') zones.add(domain);
    else zones.delete(domain);
    return { json: { status: 'ok' }, write: true };
  }
}

/** Use with `vi.stubGlobal('fetch', network.fetch)`. */
export class FakeNetwork {
  private gateways = new Map<string, FakeGateway>();

  add(kind: FakeKind, origin: string): FakeGateway {
    const gateway = new FakeGateway(kind);
    this.gateways.set(new URL(origin).origin, gateway);
    return gateway;
  }

  fetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = new URL(input instanceof Request ? input.url : input);
    const gateway = this.gateways.get(url.origin);
    if (!gateway) throw new Error(`Test tried to contact an unknown host: ${url.origin}`);
    return gateway.handle(url, init);
  };
}
