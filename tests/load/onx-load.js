// Load test for an OBSIDIAN NEXUS instance you operate (k6). It signs in, then runs two workloads together:
// analysts reading the console's main views, and a log shipper posting event batches (with detection inline).
//   docker run --rm -i --network <net> -e BASE=http://api:8000 -e ONX_USER=loadtest -e ONX_PASSWORD=... \
//     grafana/k6 run - < tests/load/onx-load.js
// Target the API directly to measure its capacity (the edge proxy limits each client address to 20 req/s)
// and raise ONX_RATE_LIMIT_PER_MINUTE for the run. Use a dedicated account with the soc_manager role or above.
import http from 'k6/http';
import { check } from 'k6';

const BASE = __ENV.BASE || 'http://api:8000';
const READ_RATE = Number(__ENV.READ_RATE || 50);      // console requests per second
const INGEST_RATE = Number(__ENV.INGEST_RATE || 5);   // batches per second
const BATCH = Number(__ENV.BATCH || 200);             // events per batch
const DURATION = __ENV.DURATION || '2m';

export const options = {
  scenarios: {
    console: { executor: 'constant-arrival-rate', exec: 'browse', rate: READ_RATE, timeUnit: '1s', duration: DURATION, preAllocatedVUs: 40, maxVUs: 200 },
    ingest: { executor: 'constant-arrival-rate', exec: 'ship', rate: INGEST_RATE, timeUnit: '1s', duration: DURATION, preAllocatedVUs: 10, maxVUs: 60 },
  },
  thresholds: {
    'http_req_failed': ['rate<0.01'],
    'http_req_duration{kind:read}': ['p(95)<500'],
    'http_req_duration{kind:ingest}': ['p(95)<2000'],
  },
  summaryTrendStats: ['avg', 'med', 'p(90)', 'p(95)', 'p(99)', 'max'],
};

export function setup() {
  const r = http.post(`${BASE}/api/auth/login`, JSON.stringify({ username: __ENV.ONX_USER, password: __ENV.ONX_PASSWORD }),
    { headers: { 'Content-Type': 'application/json' } });
  if (r.status !== 200 || !r.json('access_token')) throw new Error(`sign-in failed: ${r.status} ${r.body}`);
  return { token: r.json('access_token') };
}

const VIEWS = ['/api/soc/dashboard', '/api/alerts', '/api/events?limit=100', '/api/incidents', '/api/vulns', '/api/auth/me'];

export function browse(data) {
  const path = VIEWS[Math.floor(Math.random() * VIEWS.length)];
  const r = http.get(`${BASE}${path}`, { headers: { Authorization: `Bearer ${data.token}` }, tags: { kind: 'read', name: path.split('?')[0] } });
  check(r, { 'read 200': (x) => x.status === 200 });
}

const HOSTS = ['ws-101.lab.example', 'ws-102.lab.example', 'srv-db01.lab.example', 'srv-web01.lab.example'];
const ACTIONS = ['process_start', 'logon_success', 'logon_failure', 'dns_query', 'network_connect'];

export function ship(data) {
  const now = new Date().toISOString();
  const events = [];
  for (let i = 0; i < BATCH; i++) {
    events.push({ ts: now, source: 'loadtest', category: 'endpoint', action: ACTIONS[i % ACTIONS.length],
      host: HOSTS[i % HOSTS.length], user: `user${i % 50}`, src_ip: `192.0.2.${(i % 250) + 1}`, dst_ip: '198.51.100.10',
      dst_port: 443, process_name: 'svchost.exe', command_line: `svchost.exe -k netsvcs -p ${__VU}-${__ITER}-${i}`, severity: 'low' });
  }
  const r = http.post(`${BASE}/api/events/ingest?fmt=onx`, JSON.stringify(events),
    { headers: { Authorization: `Bearer ${data.token}`, 'Content-Type': 'application/json' }, tags: { kind: 'ingest', name: 'ingest' }, timeout: '60s' });
  check(r, { 'ingest 200': (x) => x.status === 200 && x.json('ingested') === BATCH });
}
