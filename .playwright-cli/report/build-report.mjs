import fs from 'node:fs';
import path from 'node:path';

const shotDir = '.playwright-cli/report/shots';
function imgUri(p, mime = 'image/png') {
  const b64 = fs.readFileSync(p).toString('base64');
  return `data:${mime};base64,${b64}`;
}
const uetLogo = imgUri('.playwright-cli/report/uet_logo.png', 'image/png');
const ngLogo = imgUri('public/assets/netguard-logo.jpg', 'image/jpeg');
const S = (name) => imgUri(path.join(shotDir, name), 'image/png');

// =========================================================================
// VECTOR SVG DIAGRAMS (Razor sharp at any zoom level!)
// =========================================================================

const ARCH_SVG = `
<svg viewBox="0 0 820 430" width="100%" xmlns="http://www.w3.org/2000/svg" style="font-family: 'Liberation Sans', Arial, sans-serif;">
  <defs>
    <marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0,1 L10,5 L0,9 z" fill="#1e293b"/>
    </marker>
    <marker id="arrB" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0,1 L10,5 L0,9 z" fill="#0369a1"/>
    </marker>
  </defs>
  <!-- Browser Tier -->
  <rect x="20" y="14" width="780" height="106" rx="10" fill="#f8fafc" stroke="#334155" stroke-width="1.6"/>
  <text x="36" y="34" font-size="11.5" font-weight="700" fill="#0f172a">Client Layer — Browser (Chrome / Edge / Mobile)</text>
  <rect x="40" y="46" width="215" height="60" rx="6" fill="#e0f2fe" stroke="#0284c7" stroke-width="1.2"/>
  <text x="147" y="69" font-size="11" font-weight="700" text-anchor="middle" fill="#0c4a6e">3 Role-Based Login Portals</text>
  <text x="147" y="85" font-size="9.5" text-anchor="middle" fill="#334155">#/admin-login · #/analyst-login</text>
  <text x="147" y="98" font-size="9.5" text-anchor="middle" fill="#334155">#/viewer-login (Strict 1:1 Check)</text>

  <rect x="275" y="46" width="270" height="60" rx="6" fill="#f0f9ff" stroke="#0284c7" stroke-width="1.2"/>
  <text x="410" y="69" font-size="11" font-weight="700" text-anchor="middle" fill="#0c4a6e">Pure HTML / CSS / JS SPA (15 Pages)</text>
  <text x="410" y="85" font-size="9.5" text-anchor="middle" fill="#334155">Dashboard, Live Monitor, Alerts, Firewall,</text>
  <text x="410" y="98" font-size="9.5" text-anchor="middle" fill="#334155">Playback, Speed Test, Sim Lab, Settings</text>

  <rect x="565" y="46" width="215" height="60" rx="6" fill="#ecfdf5" stroke="#059669" stroke-width="1.2"/>
  <text x="672" y="69" font-size="11" font-weight="700" text-anchor="middle" fill="#065f46">Client Core &amp; DSA Engine</text>
  <text x="672" y="85" font-size="9.5" text-anchor="middle" fill="#334155">HashTable, CircularQueue, MaxHeap,</text>
  <text x="672" y="98" font-size="9.5" text-anchor="middle" fill="#334155">Graph (BFS/DFS/Dijkstra), Z-Score, IF</text>

  <!-- HTTP / SSE Arrow -->
  <line x1="310" y1="120" x2="310" y2="158" stroke="#0369a1" stroke-width="1.6" marker-end="url(#arrB)" marker-start="url(#arrB)"/>
  <text x="320" y="143" font-size="9.5" font-weight="600" fill="#0369a1">HTTPS / HTTP + JSON (32 REST Endpoints)</text>
  <line x1="560" y1="158" x2="560" y2="120" stroke="#059669" stroke-width="1.6" stroke-dasharray="4,3" marker-end="url(#arr)"/>
  <text x="570" y="143" font-size="9.5" font-weight="600" fill="#065f46">SSE Live Stream (/api/events)</text>

  <!-- Server Tier -->
  <rect x="20" y="160" width="780" height="130" rx="10" fill="#fffbeb" stroke="#92400e" stroke-width="1.6"/>
  <text x="36" y="180" font-size="11.5" font-weight="700" fill="#78350f">Application Server Layer — Node.js Express (server.js)  /  Parallel C# .NET 8 (NetGuard.Web)</text>

  <rect x="40" y="192" width="175" height="82" rx="6" fill="#fef3c7" stroke="#d97706" stroke-width="1.2"/>
  <text x="127" y="214" font-size="10.5" font-weight="700" text-anchor="middle" fill="#78350f">Auth &amp; RBAC Middleware</text>
  <text x="127" y="231" font-size="9" text-anchor="middle" fill="#334155">Salted scrypt Hashing</text>
  <text x="127" y="244" font-size="9" text-anchor="middle" fill="#334155">5-Try Account Lockout</text>
  <text x="127" y="257" font-size="9" text-anchor="middle" fill="#334155">requireAuth / requireOps /</text>
  <text x="127" y="268" font-size="9" text-anchor="middle" fill="#334155">requireAdmin + roles.js</text>

  <rect x="230" y="192" width="180" height="82" rx="6" fill="#ffffff" stroke="#b45309" stroke-width="1.2"/>
  <text x="320" y="214" font-size="10.5" font-weight="700" text-anchor="middle" fill="#78350f">Security Ops Routes</text>
  <text x="320" y="231" font-size="9" text-anchor="middle" fill="#334155">/api/users &amp; /create</text>
  <text x="320" y="244" font-size="9" text-anchor="middle" fill="#334155">/api/alerts/triage &amp; notes</text>
  <text x="320" y="257" font-size="9" text-anchor="middle" fill="#334155">/api/firewall/blocked</text>
  <text x="320" y="268" font-size="9" text-anchor="middle" fill="#334155">/api/sessions (revoke)</text>

  <rect x="425" y="192" width="180" height="82" rx="6" fill="#ffffff" stroke="#b45309" stroke-width="1.2"/>
  <text x="515" y="214" font-size="10.5" font-weight="700" text-anchor="middle" fill="#78350f">Capture &amp; Network API</text>
  <text x="515" y="231" font-size="9" text-anchor="middle" fill="#334155">/api/captures/sessions</text>
  <text x="515" y="244" font-size="9" text-anchor="middle" fill="#334155">/api/captures/records</text>
  <text x="515" y="257" font-size="9" text-anchor="middle" fill="#334155">/api/network/speedtest/*</text>
  <text x="515" y="268" font-size="9" text-anchor="middle" fill="#334155">PCAP / CSV Codec Support</text>

  <rect x="620" y="192" width="160" height="82" rx="6" fill="#ffffff" stroke="#b45309" stroke-width="1.2"/>
  <text x="700" y="214" font-size="10.5" font-weight="700" text-anchor="middle" fill="#78350f">Real-Time Event Bus</text>
  <text x="700" y="231" font-size="9" text-anchor="middle" fill="#334155">src/lib/sse.js</text>
  <text x="700" y="244" font-size="9" text-anchor="middle" fill="#334155">Broadcasts alert triage,</text>
  <text x="700" y="257" font-size="9" text-anchor="middle" fill="#334155">blocked IPs, comments,</text>
  <text x="700" y="268" font-size="9" text-anchor="middle" fill="#334155">forced session revokes</text>

  <!-- DB Arrows -->
  <line x1="250" y1="290" x2="250" y2="326" stroke="#1e293b" stroke-width="1.5" marker-end="url(#arr)" marker-start="url(#arr)"/>
  <line x1="560" y1="290" x2="560" y2="326" stroke="#1e293b" stroke-width="1.5" marker-end="url(#arr)" marker-start="url(#arr)"/>
  <text x="260" y="313" font-size="9.5" fill="#334155">Drizzle ORM (Parameterized Queries)</text>
  <text x="570" y="313" font-size="9.5" fill="#334155">Microsoft.Data.SqlClient (C# Host)</text>

  <!-- Data Tier -->
  <rect x="20" y="328" width="780" height="86" rx="10" fill="#f1f5f9" stroke="#334155" stroke-width="1.6"/>
  <text x="36" y="348" font-size="11.5" font-weight="700" fill="#0f172a">Data Persistence Layer — Cloud SQL PostgreSQL (Runtime) / SQL Server T-SQL (C# Backend)</text>
  <text x="410" y="370" font-size="10" font-weight="600" text-anchor="middle" fill="#1e293b">8 Relational Tables (Shared Across Both Backends)</text>
  <rect x="42" y="380" width="84" height="24" rx="4" fill="#fff" stroke="#64748b"/><text x="84" y="396" font-size="9" text-anchor="middle">users</text>
  <rect x="134" y="380" width="94" height="24" rx="4" fill="#fff" stroke="#64748b"/><text x="181" y="396" font-size="9" text-anchor="middle">login_sessions</text>
  <rect x="236" y="380" width="98" height="24" rx="4" fill="#fff" stroke="#64748b"/><text x="285" y="396" font-size="9" text-anchor="middle">auth_audit_logs</text>
  <rect x="342" y="380" width="102" height="24" rx="4" fill="#fff" stroke="#64748b"/><text x="393" y="396" font-size="9" text-anchor="middle">capture_sessions</text>
  <rect x="452" y="380" width="94" height="24" rx="4" fill="#fff" stroke="#64748b"/><text x="499" y="396" font-size="9" text-anchor="middle">traffic_records</text>
  <rect x="554" y="380" width="82" height="24" rx="4" fill="#fff" stroke="#64748b"/><text x="595" y="396" font-size="9" text-anchor="middle">saved_alerts</text>
  <rect x="644" y="380" width="84" height="24" rx="4" fill="#fff" stroke="#64748b"/><text x="686" y="396" font-size="9" text-anchor="middle">alert_comments</text>
  <rect x="736" y="380" width="52" height="24" rx="4" fill="#fff" stroke="#64748b"/><text x="762" y="396" font-size="8.2" text-anchor="middle">blocked</text>
</svg>`;

const FULL_CLASS_DIAGRAM_INNER = `
  <defs>
    <marker id="cdArr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">
      <path d="M0,1 L10,5 L0,9 z" fill="#1e293b"/>
    </marker>
    <marker id="cdTri" viewBox="0 0 12 12" refX="11" refY="6" markerWidth="9" markerHeight="9" orient="auto">
      <path d="M1,1 L11,6 L1,11 z" fill="#ffffff" stroke="#1e293b" stroke-width="1.2"/>
    </marker>
    <style>
      .cls-box { fill: #ffffff; stroke: #1e293b; stroke-width: 1.3; }
      .cls-hdr { fill: #dbe5f1; stroke: #1e293b; stroke-width: 1.3; }
      .cls-hdr-d { fill: #e0f2fe; stroke: #0369a1; stroke-width: 1.3; }
      .cls-hdr-s { fill: #fef3c7; stroke: #92400e; stroke-width: 1.3; }
      .cls-t { font-family: Arial, sans-serif; font-size: 11px; font-weight: 700; fill: #0f172a; text-anchor: middle; }
      .cls-st { font-family: Arial, sans-serif; font-size: 8.5px; font-style: italic; fill: #334155; text-anchor: middle; }
      .cls-m { font-family: "Courier New", monospace; font-size: 9px; fill: #1e293b; }
      .rel { stroke: #334155; stroke-width: 1.2; fill: none; }
      .rel-d { stroke: #334155; stroke-width: 1.1; stroke-dasharray: 4,3; fill: none; }
      .lbl { font-family: Arial, sans-serif; font-size: 8.5px; fill: #334155; }
    </style>
  </defs>

  <!-- Row 1: Top orchestration -->
  <g transform="translate(20,20)">
    <rect width="210" height="122" class="cls-box"/><rect width="210" height="32" class="cls-hdr-s"/>
    <text x="105" y="13" class="cls-st">&laquo;singleton&raquo;</text>
    <text x="105" y="26" class="cls-t">NetGuardStore (state.js)</text>
    <text x="8" y="48" class="cls-m">+ currentUser: User | null</text>
    <text x="8" y="61" class="cls-m">+ records: PacketRecord[]</text>
    <text x="8" y="74" class="cls-m">+ alerts: AlertRecord[]</text>
    <text x="8" y="87" class="cls-m">+ blockedIps: FirewallRule[]</text>
    <line x1="0" y1="95" x2="210" y2="95" stroke="#1e293b" stroke-width="0.9"/>
    <text x="8" y="109" class="cls-m">+ login(portal, user, pw)</text>
    <text x="8" y="119" class="cls-m">+ triggerSpike(kind)</text>
  </g>

  <g transform="translate(290,20)">
    <rect width="230" height="122" class="cls-box"/><rect width="230" height="32" class="cls-hdr-s"/>
    <text x="115" y="13" class="cls-st">&laquo;Express / ASP.NET API&raquo;</text>
    <text x="115" y="26" class="cls-t">ApiServer (server.js)</text>
    <text x="8" y="48" class="cls-m">- app: ExpressApp</text>
    <text x="8" y="61" class="cls-m">- sseClients: Map&lt;uid,Res&gt;</text>
    <line x1="0" y1="70" x2="230" y2="70" stroke="#1e293b" stroke-width="0.9"/>
    <text x="8" y="84" class="cls-m">+ postAuthLogin(req, res)</text>
    <text x="8" y="96" class="cls-m">+ postUsersCreate(req, res)</text>
    <text x="8" y="108" class="cls-m">+ patchAlertTriage(req, res)</text>
    <text x="8" y="119" class="cls-m">+ broadcastEvent(type, data)</text>
  </g>

  <g transform="translate(580,20)">
    <rect width="215" height="122" class="cls-box"/><rect width="215" height="32" class="cls-hdr"/>
    <text x="107" y="13" class="cls-st">&laquo;module&raquo;</text>
    <text x="107" y="26" class="cls-t">RolePortalConfig (roles.js)</text>
    <text x="8" y="48" class="cls-m">+ ROLES: Admin|Analyst|Viewer</text>
    <text x="8" y="61" class="cls-m">+ ROLE_META: Record</text>
    <text x="8" y="74" class="cls-m">+ PORTAL_META: Record</text>
    <line x1="0" y1="82" x2="215" y2="82" stroke="#1e293b" stroke-width="0.9"/>
    <text x="8" y="96" class="cls-m">+ isRoleAllowedOnPortal(r,p)</text>
    <text x="8" y="108" class="cls-m">+ isAdminRole(role): bool</text>
    <text x="8" y="119" class="cls-m">+ isOpsRole(role): bool</text>
  </g>

  <g transform="translate(855,20)">
    <rect width="225" height="122" class="cls-box"/><rect width="225" height="32" class="cls-hdr"/>
    <text x="112" y="13" class="cls-st">&laquo;repository&raquo;</text>
    <text x="112" y="26" class="cls-t">DatabaseRepositories</text>
    <text x="8" y="48" class="cls-m">- pool: pg.Pool / SqlClient</text>
    <line x1="0" y1="58" x2="225" y2="58" stroke="#1e293b" stroke-width="0.9"/>
    <text x="8" y="72" class="cls-m">+ authenticatePasswordUser()</text>
    <text x="8" y="84" class="cls-m">+ createStaffUserByAdmin()</text>
    <text x="8" y="96" class="cls-m">+ listAuthActivity(uid)</text>
    <text x="8" y="108" class="cls-m">+ insertTrafficRecordsBatch()</text>
    <text x="8" y="119" class="cls-m">+ updateAlertTriage()</text>
  </g>

  <!-- Row 2: Pipeline & Security -->
  <g transform="translate(20,210)">
    <rect width="220" height="130" class="cls-box"/><rect width="220" height="32" class="cls-hdr-d"/>
    <text x="110" y="13" class="cls-st">&laquo;engine&raquo;</text>
    <text x="110" y="26" class="cls-t">FlowEngine (flows.js)</text>
    <text x="8" y="48" class="cls-m">- flows: CustomHashTable</text>
    <text x="8" y="61" class="cls-m">- recentPackets: CircularQueue</text>
    <line x1="0" y1="70" x2="220" y2="70" stroke="#1e293b" stroke-width="0.9"/>
    <text x="8" y="84" class="cls-m">+ buildBidirectionalFlowKey()</text>
    <text x="8" y="97" class="cls-m">+ ingest(record): FlowSummary</text>
    <text x="8" y="110" class="cls-m">+ getActiveFlows(): Flow[]</text>
    <text x="8" y="123" class="cls-m">+ reset(): void</text>
  </g>

  <g transform="translate(295,210)">
    <rect width="235" height="130" class="cls-box"/><rect width="235" height="32" class="cls-hdr-d"/>
    <text x="117" y="13" class="cls-st">&laquo;pipeline&raquo;</text>
    <text x="117" y="26" class="cls-t">DetectionPipeline (detection.js)</text>
    <text x="8" y="48" class="cls-m">- rules: DetectionRule[8]</text>
    <text x="8" y="61" class="cls-m">- zConfig: ZScoreConfig</text>
    <text x="8" y="74" class="cls-m">- priorityQueue: MaxHeap</text>
    <line x1="0" y1="82" x2="235" y2="82" stroke="#1e293b" stroke-width="0.9"/>
    <text x="8" y="96" class="cls-m">+ computeZScore(obs, base)</text>
    <text x="8" y="109" class="cls-m">+ runDetectionPipeline(recs)</text>
    <text x="8" y="122" class="cls-m">+ extractTrafficFeatureVector()</text>
  </g>

  <g transform="translate(585,210)">
    <rect width="225" height="130" class="cls-box"/><rect width="225" height="32" class="cls-hdr-d"/>
    <text x="112" y="13" class="cls-st">&laquo;ML anomaly scorer&raquo;</text>
    <text x="112" y="26" class="cls-t">IsolationForestEngine</text>
    <text x="8" y="48" class="cls-m">- numTrees: int</text>
    <text x="8" y="61" class="cls-m">- sampleSize: int</text>
    <text x="8" y="74" class="cls-m">- trees: IsoNode[]</text>
    <line x1="0" y1="82" x2="225" y2="82" stroke="#1e293b" stroke-width="0.9"/>
    <text x="8" y="96" class="cls-m">+ fit(featureVectors): void</text>
    <text x="8" y="109" class="cls-m">+ score(vector): number</text>
    <text x="8" y="122" class="cls-m">- pathLength(x, node, d)</text>
  </g>

  <g transform="translate(860,210)">
    <rect width="220" height="130" class="cls-box"/><rect width="220" height="32" class="cls-hdr"/>
    <text x="110" y="13" class="cls-st">&laquo;codec &amp; network&raquo;</text>
    <text x="110" y="26" class="cls-t">IpUtils &amp; PcapCodec</text>
    <text x="8" y="48" class="cls-m">+ expandIPv6(ip): string</text>
    <text x="8" y="61" class="cls-m">+ isIpInCidr(ip, cidr): bool</text>
    <text x="8" y="74" class="cls-m">+ classifyDirection(s, d)</text>
    <line x1="0" y1="82" x2="220" y2="82" stroke="#1e293b" stroke-width="0.9"/>
    <text x="8" y="96" class="cls-m">+ exportTrafficToPcap(recs)</text>
    <text x="8" y="109" class="cls-m">+ parsePcapBuffer(buf)</text>
    <text x="8" y="122" class="cls-m">+ validateAndTransformCsv()</text>
  </g>

  <!-- Row 3: Custom DSA Classes (js/core/dsa.js & NetGuard.DSA) -->
  <g transform="translate(20,415)">
    <rect width="195" height="138" class="cls-box"/><rect width="195" height="30" class="cls-hdr-d"/>
    <text x="97" y="12" class="cls-st">&laquo;DSA&raquo;</text>
    <text x="97" y="24" class="cls-t">CustomHashTable</text>
    <text x="8" y="45" class="cls-m">- buckets: Entry[][]</text>
    <text x="8" y="57" class="cls-m">- count: int</text>
    <text x="8" y="69" class="cls-m">- collisions: int</text>
    <line x1="0" y1="77" x2="195" y2="77" stroke="#1e293b" stroke-width="0.9"/>
    <text x="8" y="91" class="cls-m">- _hash(key) [FNV-1a]</text>
    <text x="8" y="103" class="cls-m">- _rehash() [LF &gt;= 0.75]</text>
    <text x="8" y="115" class="cls-m">+ set(k,v) / get(k)</text>
    <text x="8" y="127" class="cls-m">+ has(k) / delete(k)</text>
  </g>

  <g transform="translate(235,415)">
    <rect width="195" height="138" class="cls-box"/><rect width="195" height="30" class="cls-hdr-d"/>
    <text x="97" y="12" class="cls-st">&laquo;DSA&raquo;</text>
    <text x="97" y="24" class="cls-t">CircularQueue</text>
    <text x="8" y="45" class="cls-m">- buffer: T[]</text>
    <text x="8" y="57" class="cls-m">- head, tail, count: int</text>
    <text x="8" y="69" class="cls-m">- overwrittenCount: int</text>
    <line x1="0" y1="77" x2="195" y2="77" stroke="#1e293b" stroke-width="0.9"/>
    <text x="8" y="91" class="cls-m">+ enqueue(item) [O(1)]</text>
    <text x="8" y="103" class="cls-m">+ dequeue(): T [O(1)]</text>
    <text x="8" y="115" class="cls-m">+ peek() / toArray()</text>
    <text x="8" y="127" class="cls-m">+ clear(): void</text>
  </g>

  <g transform="translate(450,415)">
    <rect width="195" height="138" class="cls-box"/><rect width="195" height="30" class="cls-hdr-d"/>
    <text x="97" y="12" class="cls-st">&laquo;DSA&raquo;</text>
    <text x="97" y="24" class="cls-t">MaxHeap</text>
    <text x="8" y="45" class="cls-m">- heap: T[]</text>
    <text x="8" y="57" class="cls-m">- compare: Function</text>
    <line x1="0" y1="68" x2="195" y2="68" stroke="#1e293b" stroke-width="0.9"/>
    <text x="8" y="82" class="cls-m">+ insert(item) [O(log n)]</text>
    <text x="8" y="95" class="cls-m">+ extractMax() [O(log n)]</text>
    <text x="8" y="108" class="cls-m">+ topK(k): T[]</text>
    <text x="8" y="121" class="cls-m">- _siftUp() / _siftDown()</text>
  </g>

  <g transform="translate(665,415)">
    <rect width="195" height="138" class="cls-box"/><rect width="195" height="30" class="cls-hdr-d"/>
    <text x="97" y="12" class="cls-st">&laquo;DSA&raquo;</text>
    <text x="97" y="24" class="cls-t">CustomLinkedList</text>
    <text x="8" y="45" class="cls-m">- head, tail: Node</text>
    <text x="8" y="57" class="cls-m">- count, maxNodes: int</text>
    <line x1="0" y1="68" x2="195" y2="68" stroke="#1e293b" stroke-width="0.9"/>
    <text x="8" y="82" class="cls-m">+ prepend(val) [O(1)]</text>
    <text x="8" y="95" class="cls-m">+ append(val) [O(1)]</text>
    <text x="8" y="108" class="cls-m">+ removeHead()/removeTail()</text>
    <text x="8" y="121" class="cls-m">+ toArray(limit): T[]</text>
  </g>

  <g transform="translate(880,415)">
    <rect width="200" height="138" class="cls-box"/><rect width="200" height="30" class="cls-hdr-d"/>
    <text x="100" y="12" class="cls-st">&laquo;DSA + Algorithms&raquo;</text>
    <text x="100" y="24" class="cls-t">AdjacencyListGraph</text>
    <text x="8" y="45" class="cls-m">- adjacency: Map&lt;id,EdgeMap&gt;</text>
    <line x1="0" y1="56" x2="200" y2="56" stroke="#1e293b" stroke-width="0.9"/>
    <text x="8" y="70" class="cls-m">+ addNode(id) / addEdge()</text>
    <text x="8" y="82" class="cls-m">+ bfs(start) / dfs(start)</text>
    <text x="8" y="94" class="cls-m">+ dijkstra(src, dst)</text>
    <text x="8" y="110" class="cls-m">mergeSort(items, cmp)</text>
    <text x="8" y="123" class="cls-m">binarySearch(sorted, cmp)</text>
  </g>

  <!-- Relations -->
  <line x1="230" y1="78" x2="290" y2="78" class="rel" marker-end="url(#cdArr)"/>
  <text x="242" y="72" class="lbl">HTTP/SSE</text>
  <line x1="520" y1="78" x2="580" y2="78" class="rel-d" marker-end="url(#cdArr)"/>
  <text x="530" y="72" class="lbl">checks</text>
  <line x1="520" y1="108" x2="855" y2="108" class="rel" marker-end="url(#cdArr)"/>
  <text x="680" y="103" class="lbl">reads / writes</text>

  <line x1="125" y1="142" x2="125" y2="210" class="rel" marker-end="url(#cdArr)"/>
  <line x1="240" y1="275" x2="295" y2="275" class="rel" marker-end="url(#cdArr)"/>
  <line x1="530" y1="275" x2="585" y2="275" class="rel" marker-end="url(#cdArr)"/>
  <text x="539" y="269" class="lbl">scores</text>
  <line x1="125" y1="340" x2="120" y2="415" class="rel" marker-end="url(#cdArr)"/>
  <line x1="175" y1="340" x2="310" y2="415" class="rel" marker-end="url(#cdArr)"/>
  <line x1="415" y1="340" x2="545" y2="415" class="rel" marker-end="url(#cdArr)"/>
  <line x1="460" y1="340" x2="755" y2="415" class="rel" marker-end="url(#cdArr)"/>
  <line x1="210" y1="142" x2="960" y2="415" class="rel-d" marker-end="url(#cdArr)"/>
  <line x1="880" y1="480" x2="645" y2="480" class="rel-d" marker-end="url(#cdArr)"/>
  <text x="720" y="474" class="lbl">uses min-heap</text>
`;

const CLASS_LEFT_SVG = `<svg viewBox="0 0 560 580" width="100%" xmlns="http://www.w3.org/2000/svg">${FULL_CLASS_DIAGRAM_INNER}</svg>`;
const CLASS_RIGHT_SVG = `<svg viewBox="540 0 560 580" width="100%" xmlns="http://www.w3.org/2000/svg">${FULL_CLASS_DIAGRAM_INNER}</svg>`;
const CLASS_FULL_SVG = `<svg viewBox="0 0 1100 580" width="100%" xmlns="http://www.w3.org/2000/svg">${FULL_CLASS_DIAGRAM_INNER}</svg>`;

const USE_CASE_SVG = `
<svg viewBox="0 0 900 540" width="100%" xmlns="http://www.w3.org/2000/svg" style="font-family: Arial, sans-serif;">
  <rect x="195" y="18" width="510" height="502" rx="8" fill="#f8fafc" stroke="#1e293b" stroke-width="1.8"/>
  <text x="450" y="40" font-size="12" font-weight="700" text-anchor="middle" fill="#0f172a">NetGuard — Network Monitoring &amp; SOC Platform</text>

  <!-- Actors Left -->
  <g transform="translate(50,80)">
    <circle cx="25" cy="14" r="11" fill="#e0f2fe" stroke="#0284c7" stroke-width="1.8"/>
    <line x1="25" y1="25" x2="25" y2="55" stroke="#0284c7" stroke-width="1.8"/>
    <line x1="6" y1="36" x2="44" y2="36" stroke="#0284c7" stroke-width="1.8"/>
    <line x1="25" y1="55" x2="9" y2="78" stroke="#0284c7" stroke-width="1.8"/>
    <line x1="25" y1="55" x2="41" y2="78" stroke="#0284c7" stroke-width="1.8"/>
    <text x="25" y="96" font-size="11" font-weight="700" text-anchor="middle" fill="#0c4a6e">Admin</text>
  </g>
  <g transform="translate(50,240)">
    <circle cx="25" cy="14" r="11" fill="#fef3c7" stroke="#d97706" stroke-width="1.8"/>
    <line x1="25" y1="25" x2="25" y2="55" stroke="#d97706" stroke-width="1.8"/>
    <line x1="6" y1="36" x2="44" y2="36" stroke="#d97706" stroke-width="1.8"/>
    <line x1="25" y1="55" x2="9" y2="78" stroke="#d97706" stroke-width="1.8"/>
    <line x1="25" y1="55" x2="41" y2="78" stroke="#d97706" stroke-width="1.8"/>
    <text x="25" y="96" font-size="11" font-weight="700" text-anchor="middle" fill="#78350f">SOC Analyst</text>
  </g>
  <g transform="translate(50,395)">
    <circle cx="25" cy="14" r="11" fill="#d1fae5" stroke="#059669" stroke-width="1.8"/>
    <line x1="25" y1="25" x2="25" y2="55" stroke="#059669" stroke-width="1.8"/>
    <line x1="6" y1="36" x2="44" y2="36" stroke="#059669" stroke-width="1.8"/>
    <line x1="25" y1="55" x2="9" y2="78" stroke="#059669" stroke-width="1.8"/>
    <line x1="25" y1="55" x2="41" y2="78" stroke="#059669" stroke-width="1.8"/>
    <text x="25" y="96" font-size="11" font-weight="700" text-anchor="middle" fill="#065f46">Viewer</text>
  </g>

  <!-- Actors Right -->
  <g transform="translate(790,145)">
    <circle cx="25" cy="14" r="11" fill="#f1f5f9" stroke="#334155" stroke-width="1.8"/>
    <line x1="25" y1="25" x2="25" y2="55" stroke="#334155" stroke-width="1.8"/>
    <line x1="6" y1="36" x2="44" y2="36" stroke="#334155" stroke-width="1.8"/>
    <line x1="25" y1="55" x2="9" y2="78" stroke="#334155" stroke-width="1.8"/>
    <line x1="25" y1="55" x2="41" y2="78" stroke="#334155" stroke-width="1.8"/>
    <text x="25" y="96" font-size="10.5" font-weight="700" text-anchor="middle" fill="#1e293b">Detection Engine</text>
    <text x="25" y="109" font-size="9" text-anchor="middle" fill="#475569">(Rules/Z/IF)</text>
  </g>
  <g transform="translate(790,340)">
    <circle cx="25" cy="14" r="11" fill="#f1f5f9" stroke="#334155" stroke-width="1.8"/>
    <line x1="25" y1="25" x2="25" y2="55" stroke="#334155" stroke-width="1.8"/>
    <line x1="6" y1="36" x2="44" y2="36" stroke="#334155" stroke-width="1.8"/>
    <line x1="25" y1="55" x2="9" y2="78" stroke="#334155" stroke-width="1.8"/>
    <line x1="25" y1="55" x2="41" y2="78" stroke="#334155" stroke-width="1.8"/>
    <text x="25" y="96" font-size="10.5" font-weight="700" text-anchor="middle" fill="#1e293b">Database</text>
    <text x="25" y="109" font-size="9" text-anchor="middle" fill="#475569">(Postgres / SQL)</text>
  </g>

  <!-- Lines from actors (drawn behind ovals so text stays clean) -->
  <line x1="95" y1="115" x2="220" y2="78" stroke="#0284c7" stroke-width="1.1"/>
  <line x1="95" y1="115" x2="450" y2="78" stroke="#0284c7" stroke-width="1.1"/>
  <line x1="95" y1="120" x2="230" y2="130" stroke="#0284c7" stroke-width="1.1"/>
  <line x1="95" y1="120" x2="450" y2="130" stroke="#0284c7" stroke-width="1.1"/>
  <line x1="95" y1="125" x2="230" y2="190" stroke="#0284c7" stroke-width="1.0" opacity="0.7"/>
  <line x1="95" y1="125" x2="230" y2="248" stroke="#0284c7" stroke-width="1.0" opacity="0.7"/>

  <line x1="95" y1="275" x2="220" y2="78" stroke="#d97706" stroke-width="1.1"/>
  <line x1="95" y1="275" x2="230" y2="190" stroke="#d97706" stroke-width="1.1"/>
  <line x1="95" y1="275" x2="230" y2="248" stroke="#d97706" stroke-width="1.1"/>
  <line x1="95" y1="280" x2="230" y2="306" stroke="#d97706" stroke-width="1.1"/>
  <line x1="95" y1="285" x2="230" y2="368" stroke="#d97706" stroke-width="1.0" opacity="0.7"/>

  <line x1="95" y1="430" x2="220" y2="78" stroke="#059669" stroke-width="1.1"/>
  <line x1="95" y1="430" x2="230" y2="368" stroke="#059669" stroke-width="1.1"/>
  <line x1="95" y1="432" x2="230" y2="426" stroke="#059669" stroke-width="1.1"/>
  <line x1="95" y1="435" x2="455" y2="426" stroke="#059669" stroke-width="1.0" opacity="0.8"/>
  <line x1="95" y1="438" x2="230" y2="480" stroke="#059669" stroke-width="1.1"/>

  <line x1="785" y1="185" x2="675" y2="190" stroke="#334155" stroke-width="1.1"/>
  <line x1="785" y1="190" x2="675" y2="248" stroke="#334155" stroke-width="1.1"/>
  <line x1="785" y1="195" x2="675" y2="306" stroke="#334155" stroke-width="1.1"/>

  <line x1="785" y1="378" x2="675" y2="368" stroke="#334155" stroke-width="1.1"/>
  <line x1="785" y1="375" x2="670" y2="130" stroke="#334155" stroke-width="1.0" opacity="0.7"/>
  <line x1="785" y1="370" x2="670" y2="78" stroke="#334155" stroke-width="1.0" opacity="0.6"/>

  <!-- Use Cases (Ovals on top so text is never crossed by connector lines) -->
  ${[
    [340, 78, 120, 20, 'Sign In via Dedicated Portal'],
    [560, 78, 110, 20, 'Create Staff & Approve Users'],
    [350, 130, 120, 20, 'Retention & SHA-256 Backup'],
    [560, 130, 110, 20, 'Revoke Any Active Session'],
    [350, 190, 120, 20, 'Triage Alerts & Playbooks'],
    [565, 190, 110, 20, 'Detect Anomalies (3 Engines)'],
    [350, 248, 120, 20, 'Manage Firewall IP/CIDR'],
    [565, 248, 110, 20, 'Auto-Mitigation Thresholds'],
    [350, 306, 120, 20, 'Run Simulation / Spike Lab'],
    [565, 306, 110, 20, 'Push Real-Time SSE Events'],
    [350, 368, 120, 20, 'Live Monitor & Topology'],
    [565, 368, 110, 20, 'Persist Sessions & Audits'],
    [350, 426, 120, 20, 'Run WiFi / Speed Test'],
    [565, 426, 110, 20, 'Request Viewer Account'],
    [350, 480, 120, 20, 'Export CSV/PCAP & Comment'],
  ].map(([cx, cy, rx, ry, txt]) =>
    `<ellipse cx="${cx}" cy="${cy}" rx="${rx}" ry="${ry}" fill="#ffffff" stroke="#334155" stroke-width="1.2"/>
     <text x="${cx}" y="${cy + 3.5}" font-size="9.5" text-anchor="middle" fill="#0f172a">${txt}</text>`
  ).join('')}
</svg>`;

const ACTIVITY_SVG_INNER = `
  <defs>
    <marker id="acArr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto">
      <path d="M0,1 L10,5 L0,9 z" fill="#1e293b"/>
    </marker>
    <style>
      .lane-h { fill: #dbe5f1; stroke: #334155; stroke-width: 1.2; }
      .lane-b { fill: #ffffff; stroke: #94a3b8; stroke-width: 1.0; }
      .lane-t { font-family: Arial, sans-serif; font-size: 10.5px; font-weight: 700; fill: #0f172a; text-anchor: middle; }
      .act { fill: #f8fafc; stroke: #1e293b; stroke-width: 1.2; rx: 7; }
      .act-t { font-family: Arial, sans-serif; font-size: 9.2px; fill: #0f172a; text-anchor: middle; }
      .dec { fill: #fef3c7; stroke: #92400e; stroke-width: 1.2; }
      .flow { stroke: #1e293b; stroke-width: 1.25; fill: none; marker-end: url(#acArr); }
      .fl { font-family: Arial, sans-serif; font-size: 8.5px; font-weight: 700; fill: #0f172a; }
    </style>
  </defs>
  <!-- 4 Swimlanes -->
  ${[
    [10, 195, 'User / Browser UI'],
    [205, 195, 'Express API &amp; RBAC'],
    [400, 210, 'DSA &amp; Detection Engine'],
    [610, 190, 'PostgreSQL / SQL Server'],
  ].map(([x, w, title]) => `
    <rect x="${x}" y="12" width="${w}" height="30" class="lane-h"/>
    <text x="${x + w / 2}" y="31" class="lane-t">${title}</text>
    <rect x="${x}" y="42" width="${w}" height="520" class="lane-b"/>
  `).join('')}

  <!-- Start Node -->
  <circle cx="107" cy="68" r="10" fill="#0f172a"/>
  <path d="M107,78 L107,98" class="flow"/>

  <rect x="28" y="98" width="158" height="36" class="act"/>
  <text x="107" y="114" class="act-t">Select Portal (Admin,</text>
  <text x="107" y="126" class="act-t">Analyst, or Viewer)</text>
  <path d="M186,116 L225,116" class="flow"/>

  <rect x="225" y="96" width="156" height="40" class="act"/>
  <text x="303" y="113" class="act-t">Verify scrypt Password &amp;</text>
  <text x="303" y="125" class="act-t">1:1 Role-to-Portal Match</text>
  <path d="M381,116 L628,116" class="flow"/>

  <rect x="628" y="96" width="154" height="40" class="act"/>
  <text x="705" y="113" class="act-t">Fetch User &amp; Write</text>
  <text x="705" y="125" class="act-t">auth_audit_logs + Session</text>
  <path d="M628,136 L345,165" class="flow"/>

  <!-- Decision: Valid? -->
  <polygon points="303,160 348,186 303,212 258,186" class="dec"/>
  <text x="303" y="189" class="act-t" font-weight="700">Valid?</text>
  <path d="M258,186 L186,186" class="flow"/>
  <text x="214" y="180" class="fl">No (401/403)</text>
  <rect x="28" y="168" width="158" height="36" class="act"/>
  <text x="107" y="184" class="act-t">Show Error / Lock After</text>
  <text x="107" y="196" class="act-t">5 Failed Attempts</text>

  <path d="M303,212 L303,240" class="flow"/>
  <text x="310" y="229" class="fl">Yes</text>

  <rect x="225" y="240" width="156" height="36" class="act"/>
  <text x="303" y="256" class="act-t">Load Role Console &amp;</text>
  <text x="303" y="268" class="act-t">Open SSE (/api/events)</text>
  <path d="M225,258 L186,258" class="flow"/>

  <rect x="28" y="240" width="158" height="38" class="act"/>
  <text x="107" y="256" class="act-t">Start Capture / Burst /</text>
  <text x="107" y="268" class="act-t">5-Stage Presentation</text>
  <path d="M186,278 L420,278" class="flow"/>

  <rect x="420" y="258" width="170" height="44" class="act"/>
  <text x="505" y="275" class="act-t">FlowEngine + DSA Structures</text>
  <text x="505" y="287" class="act-t">(HashTable, CircularQueue,</text>
  <text x="505" y="298" class="act-t">Graph &amp; LinkedList)</text>
  <path d="M505,302 L505,332" class="flow"/>

  <rect x="420" y="332" width="170" height="42" class="act"/>
  <text x="505" y="349" class="act-t">3-Layer Detection Pipeline</text>
  <text x="505" y="362" class="act-t">(Rules · Z-Score · IsoForest)</text>
  <path d="M505,374 L505,398" class="flow"/>

  <polygon points="505,398 552,424 505,450 458,424" class="dec"/>
  <text x="505" y="427" class="act-t" font-weight="700">Anomaly?</text>
  <path d="M458,424 L186,424" class="flow"/>
  <text x="320" y="418" class="fl">No (Normal)</text>
  <rect x="28" y="406" width="158" height="36" class="act"/>
  <text x="107" y="422" class="act-t">Update Charts, KPIs &amp;</text>
  <text x="107" y="434" class="act-t">Topology Green Flows</text>

  <path d="M552,424 L590,424 L590,478 L505,478" class="flow"/>
  <text x="562" y="418" class="fl">Yes</text>

  <rect x="225" y="460" width="280" height="42" class="act"/>
  <text x="365" y="477" class="act-t">Rank via MaxHeap · Raise Alert Banner ·</text>
  <text x="365" y="490" class="act-t">Admin/Analyst Triage or Auto-Block IP</text>
  <path d="M505,481 L628,481" class="flow"/>

  <rect x="628" y="460" width="154" height="42" class="act"/>
  <text x="705" y="477" class="act-t">Save Capture, Alert,</text>
  <text x="705" y="490" class="act-t">Comments &amp; Blocked IPs</text>

  <path d="M225,481 L156,481" class="flow"/>
  <rect x="28" y="463" width="128" height="36" class="act"/>
  <text x="92" y="479" class="act-t">Export CSV / PCAP</text>
  <text x="92" y="491" class="act-t">&amp; Final Report</text>
  <path d="M92,499 L92,526" class="flow"/>
  <!-- End node -->
  <circle cx="92" cy="538" r="10" fill="#ffffff" stroke="#0f172a" stroke-width="2"/>
  <circle cx="92" cy="538" r="6" fill="#0f172a"/>
`;

const ACTIVITY_SVG = `<svg viewBox="0 0 810 572" width="100%" xmlns="http://www.w3.org/2000/svg">${ACTIVITY_SVG_INNER}</svg>`;

// =========================================================================
// PAGE BUILDER WITH EXACT AUTOMATIC TOC + TABLE OF FIGURES PAGE NUMBERS
// =========================================================================
const pages = []; // { kind, tocEntries: [{level, label}], figures: [{num, caption}], html }
let figCounter = 0;

function fig(fileOrSvg, caption, maxH = '245px', isSvg = false) {
  figCounter++;
  const n = figCounter;
  const content = isSvg
    ? `<div class="fig-svg-wrap" style="max-height:${maxH}">${fileOrSvg}</div>`
    : `<img src="${fileOrSvg}" class="fig-img" style="max-height:${maxH}" alt="${caption}"/>`;
  return {
    n,
    caption,
    html: `<figure class="fig">${content}<figcaption>Figure ${n}: ${caption}</figcaption></figure>`,
  };
}

function addPage({ section = null, subs = [], figs = [], body }) {
  pages.push({ section, subs, figs, body });
}

// Placeholder indices for Cover (1), TOC (2..3), Table of Figures (4)
// We push actual content pages starting at page 5!
const contentStartPage = 5;

// Helper to track figures inside HTML cleanly
function renderFigBlock(imgSrc, caption, maxH = '225px', isSvg = false) {
  const f = fig(imgSrc, caption, maxH, isSvg);
  return { f, html: f.html };
}

// Pre-build figure objects in exact document order
const F_GATEWAY = renderFigBlock(S('fig_gateway.png'), 'NetGuard three-portal access gateway (Admin, Analyst, Viewer)', '235px');
const F_ADMIN_LOGIN = renderFigBlock(S('fig_admin_login.png'), 'Dedicated Admin Login portal (sky-blue theme)', '225px');
const F_VIEWER_LOGIN = renderFigBlock(S('fig_viewer_login.png'), 'Dedicated Viewer Login portal (emerald theme with request tab)', '225px');
const F_ANALYST_LOGIN = renderFigBlock(S('fig_analyst_login.png'), 'Dedicated SOC Analyst Login portal (amber theme)', '225px');
const F_DASHBOARD = renderFigBlock(S('fig_dashboard.png'), 'Admin Dashboard with live packet rate, bandwidth, and KPI cards', '245px');
const F_LIVE_MON = renderFigBlock(S('fig_live_monitoring.png'), 'Live Monitoring stream for dual-stack IPv4/IPv6 traffic', '240px');
const F_TRAFFIC_AN = renderFigBlock(S('fig_traffic_analysis.png'), 'Traffic Analysis charts and protocol breakdown', '235px');
const F_THREAT_DET = renderFigBlock(S('fig_threat_detection.png'), 'Three-layer Threat Detection engine (Rules, Z-Score, Isolation Forest)', '240px');
const F_ALERTS = renderFigBlock(S('fig_alerts_center.png'), 'Alerts Center with severity filtering, triage, and notes', '235px');
const F_TOPOLOGY = renderFigBlock(S('fig_topology.png'), 'Interactive Network Topology with live spike alert and DSA path finder', '255px');
const F_DEVICES = renderFigBlock(S('fig_devices.png'), 'Devices & Intelligence fleet table (28 campus endpoints)', '235px');
const F_PLAYBACK = renderFigBlock(S('fig_playback.png'), 'Traffic Playback timeline for replaying captured sessions', '225px');
const F_REPORTS = renderFigBlock(S('fig_reports.png'), 'Reports & History with saved SQL sessions and CSV/PCAP exports', '225px');
const F_SPEED = renderFigBlock(S('fig_speed_test.png'), 'Built-in WiFi & Network Speed Test probe', '230px');
const F_FIREWALL = renderFigBlock(S('fig_firewall.png'), 'Firewall & Blocking rules with iptables, PowerShell, and pfSense output', '235px');
const F_MITIGATE = renderFigBlock(S('fig_auto_mitigation.png'), 'Auto-Mitigation threshold rules and containment actions', '230px');
const F_SIM_LAB = renderFigBlock(S('fig_simulation_lab.png'), 'Simulation Lab for controlled attack and burst injection', '225px');
const F_PRESENT = renderFigBlock(S('fig_presentation_mode.png'), 'Automated 5-stage classroom Presentation Mode', '225px');
const F_SETTINGS_TOP = renderFigBlock(S('fig_settings_top.png'), 'Admin Settings: theme, retention policy, and user approvals', '225px');
const F_SETTINGS_RBAC = renderFigBlock(S('fig_settings_rbac.png'), 'Staff provisioning form and Admin vs Analyst vs Viewer access matrix', '225px');
const F_VIEWER_DASH = renderFigBlock(S('fig_viewer_dash.png'), 'Viewer Read-Only Console (emerald banner and locked operations)', '240px');
const F_ANALYST_DASH = renderFigBlock(S('fig_analyst_dash.png'), 'SOC Analyst Operations Console (amber banner, ops unlocked)', '240px');
const F_ARCH = renderFigBlock(ARCH_SVG, 'Three-tier system architecture of NetGuard', '265px', true);
const F_CLASS_L = renderFigBlock(CLASS_LEFT_SVG, 'UML Class Diagram (left half — API, Store, Flow, and Detection)', '430px', true);
const F_CLASS_R = renderFigBlock(CLASS_RIGHT_SVG, 'UML Class Diagram (right half — Roles, DB, Graph, and Isolation Forest)', '430px', true);
const F_CLASS_ALL = renderFigBlock(CLASS_FULL_SVG, 'Complete UML Class Diagram of NetGuard', '360px', true);
const F_USECASE = renderFigBlock(USE_CASE_SVG, 'Use Case Diagram showing Admin, Analyst, Viewer, Engine, and Database', '430px', true);
const F_ACTIVITY = renderFigBlock(ACTIVITY_SVG, 'Swimlane Activity Diagram of an end-to-end NetGuard session', '460px', true);

// PAGE 5: Project Overview — Executive Summary & Problem Statement
addPage({
  section: 'Project Overview',
  subs: ['Executive Summary', 'Problem Statement'],
  figs: [],
  body: `
    <h1 class="sec-h1">Project Overview</h1>
    <h2 class="sub-h2"><span class="dia">❖</span> Executive Summary:</h2>
    <p><strong>NetGuard</strong> is a full-stack network monitoring, traffic analytics, and threat detection web application that our group built for our Data Structures and Algorithms final project. Instead of printing textbook examples in a black console window, we wanted to build something that actually looks and behaves like a real Security Operations Center (SOC) dashboard — a tool where a student or teacher can watch packets arrive live, trigger a sudden SYN flood spike, trace routes across a 29-node campus network graph, and block an offending IP address in real time.</p>
    <p>Under the hood, the live web version uses pure <strong>HTML, CSS, and vanilla JavaScript ES modules</strong> on the frontend (with no React or heavy framework) talking to a pure JavaScript <strong>Express.js</strong> server backed by <strong>Cloud SQL PostgreSQL</strong>. Alongside it, we also maintained a parallel <strong>C# / .NET 8</strong> Clean Architecture solution under <code>/NetGuard/</code> with matching data structures, T-SQL schema scripts for Microsoft SQL Server, and an ASP.NET Core host.</p>
    <p>All core data structures — a chained <code>CustomHashTable</code>, a bounded <code>CircularQueue</code>, a binary <code>MaxHeap</code>, a doubly-linked <code>CustomLinkedList</code>, an <code>AdjacencyListGraph</code> with BFS, DFS, and Dijkstra shortest path, plus <code>mergeSort</code> and <code>binarySearch</code> — were written by hand from scratch. On top of those structures we layered three detection engines: rule-based signatures, statistical Z-Score burst detection, and an Isolation Forest anomaly scorer.</p>
    <p>Nobody can enter NetGuard without a valid database-verified login. We separated access into three color-coded portals — <strong>Admin</strong> (sky-blue), <strong>Analyst</strong> (amber), and <strong>Viewer</strong> (emerald) — with salted <code>scrypt</code> password hashing, 5-attempt lockout protection, and strict server-side role checks. Please note that in this Linux web container, network packets are simulated in real time rather than sniffed off a physical Wi-Fi card via Npcap; the built-in Speed Test, database persistence, authentication, and detection algorithms all run genuinely end to end.</p>

    <h2 class="sub-h2"><span class="dia">❖</span> Problem Statement:</h2>
    <p>When you study data structures in a typical semester, each structure gets introduced in a tiny isolated lab: push five integers onto a heap, insert three strings into a hash table, run Dijkstra on a four-vertex diagram on paper. By the end of the term, it is genuinely hard to picture why an engineer chooses a circular queue over a normal array, or why a chained hash table matters once thousands of records arrive every second.</p>
    <p>At the same time, real network monitoring tools like Wireshark or enterprise SIEM consoles are intimidating during a short class presentation. They either drown students in raw hex frames or require expensive servers and administrator drivers just to demonstrate a port scan or a DDoS burst. We wanted to solve both problems together: build a clean, approachable SOC web platform where every custom data structure has a visible, measurable job — and make sure the system enforces realistic role-based security instead of leaving everything open to any visitor.</p>
  `,
});

// PAGE 6: Objectives, Tools & Technologies
addPage({
  section: null,
  subs: ['Objectives of the Project', 'Tools and Technologies'],
  figs: [],
  body: `
    <h2 class="sub-h2"><span class="dia">❖</span> Objectives of the Project:</h2>
    <ul class="chev">
      <li>Build a realistic, responsive SOC web console with 15 monitoring, analysis, mitigation, and governance pages using pure HTML, CSS, and JavaScript.</li>
      <li>Implement our core data structures manually (hash table, circular queue, binary max-heap, doubly-linked list, adjacency-list graph, merge sort, and binary search) and wire every one of them into real features — not dead demo scripts.</li>
      <li>Aggregate dual-stack IPv4 and IPv6 packets into bidirectional 5-tuple flows without double-counting traffic.</li>
      <li>Combine three threat detection methods — signature rules, Z-Score statistical bursts, and Isolation Forest scoring — to catch SYN floods, port scans, volume spikes, and malformed flags.</li>
      <li>Visualize a 28-device campus fleet on an interactive network topology graph where users can run BFS, DFS, and Dijkstra shortest-path checks directly.</li>
      <li>Enforce mandatory database-verified authentication with three strictly separated login portals (Admin, Analyst, Viewer), salted password hashing, account lockout, and active session revocation.</li>
      <li>Keep the platform easy to present in front of a class by including controlled attack simulations, sudden spike banners, a 5-stage automated Presentation Mode, PCAP/CSV exports, and a live network Speed Test.</li>
      <li>Document our honest environment limitations clearly (PostgreSQL in Cloud SQL vs. T-SQL SQL Server scripts, simulated capture on Linux vs. Npcap on Windows).</li>
    </ul>

    <h2 class="sub-h2"><span class="dia">❖</span> Tools and Technologies:</h2>
    <p>The table below summarizes the main tools and technologies we used across both the running web app and our parallel .NET 8 solution.</p>
    <table class="tbl">
      <thead><tr><th style="width:28%">Tool / Technology</th><th>How We Used It in NetGuard</th></tr></thead>
      <tbody>
        <tr><td>HTML5, CSS3 &amp; Vanilla JS (ESM)</td><td>Complete 15-page SOC interface, dark/light themes, responsive mobile/tablet/desktop shell, and core DSA modules.</td></tr>
        <tr><td>Node.js &amp; Express.js</td><td>Pure JavaScript backend (<code>server.js</code>) exposing 32 REST endpoints, RBAC middleware, Speed Test probes, and Server-Sent Events (<code>/api/events</code>).</td></tr>
        <tr><td>Cloud SQL (PostgreSQL) &amp; Drizzle ORM</td><td>Persistent storage for all 8 relational tables (users, sessions, auth audits, captures, traffic records, alerts, comments, and firewall rules).</td></tr>
        <tr><td>C# &amp; .NET 8 (Parallel Solution)</td><td>Modular Clean Architecture solution (<code>NetGuard.sln</code>) with matching DSA library, SQL Server T-SQL repositories, ASP.NET Core Web API, and WPF desktop project.</td></tr>
        <tr><td>Node Built-in Test Runner (<code>node:test</code>)</td><td>Automated unit test suite (<code>js/core/netguard.test.js</code>) verifying all DSA, IPv4/IPv6, CSV, detection, PCAP, security, and role-portal rules.</td></tr>
        <tr><td>Cryptography (<code>node:crypto</code>)</td><td>Salted <code>scrypt</code> password hashing, constant-time comparisons, SHA-256 session tokens, and SHA-256 backup digests.</td></tr>
        <tr><td>Playwright CLI &amp; FFmpeg</td><td>End-to-end visual verification across desktop and mobile viewports, automated walkthrough recording, and report PDF generation.</td></tr>
        <tr><td>Google Chrome / Microsoft Edge</td><td>Running, inspecting, and presenting the live web application on localhost and hosted URLs.</td></tr>
      </tbody>
    </table>
  `,
});

// PAGE 7: Key Outcomes, Scope of Project + Fig 1
addPage({
  section: null,
  subs: ['Key Outcomes', 'Scope of Project'],
  figs: [F_GATEWAY.f],
  body: `
    <h2 class="sub-h2"><span class="dia">❖</span> Key Outcomes:</h2>
    <ul class="chev">
      <li>A complete, database-backed SOC web platform featuring 15 functional pages, light and dark themes, a command palette, and responsive layouts that run with a single <code>npm start</code> command.</li>
      <li>Seven hand-coded data structures and algorithms actively powering packet flow tracking, bounded streaming buffers, top-K alert ranking, graph traversal, sorting, and binary searching.</li>
      <li>Three separate, color-coded login portals enforcing strict 1:1 role isolation on both the browser UI and the backend API — plus Admin-only provisioning for separate Analyst accounts.</li>
      <li>Live traffic visualization, sudden traffic spike alerts with optional sound chimes, automated mitigation threshold rules, ready-to-copy firewall rules (<code>iptables</code>, Windows PowerShell, <code>pfSense</code>), and real Wireshark <code>.pcap</code> export/import.</li>
      <li>Fourteen automated unit tests (14/14 passing) plus built-in micro-benchmarks comparing our custom structures against native JavaScript structures on 5,000 items.</li>
      <li>A scientific NetGuard logo used consistently across the login portals, navigation sidebar, topbar, Presentation Mode, Settings, and browser favicon.</li>
    </ul>

    <h2 class="sub-h2"><span class="dia">❖</span> Scope of Project:</h2>
    <p>NetGuard models a realistic university campus network made up of 28 tracked endpoints: core gateways, an edge firewall, DNS/auth/web/database servers, campus Wi-Fi access points, lab workstations, printers, and IoT CCTV sensors. Users can observe traffic continuously, filter packets by protocol or IP version, inspect dual-stack IPv4/IPv6 flows, replay saved sessions, test live upload/download latency, and manage incident response workflows.</p>
    ${F_GATEWAY.html}
  `,
});

// PAGE 8: Scope continuation + Fig 2 (Dashboard) + Project Significance
addPage({
  section: null,
  subs: ['Project Significance'],
  figs: [F_DASHBOARD.f],
  body: `
    <p>To keep the project honest and achievable within one semester, we defined clear boundaries from the start. We do not connect directly to live university router mirrors or install kernel drivers on the Linux cloud host. Instead, packet generation runs deterministically inside the simulator while every downstream step — hashing, queueing, flow aggregation, Z-Score math, Isolation Forest scoring, alert triage, firewall rule generation, SQL persistence, and real-time SSE broadcasts — executes for real. The companion C# .NET 8 solution also provides full Windows-ready SharpPcap/Npcap hooks and a Microsoft SQL Server schema for standalone desktop deployment.</p>

    ${F_DASHBOARD.html}

    <h2 class="sub-h2"><span class="dia">❖</span> Project Significance:</h2>
    <p>Building NetGuard pulled together three core courses we are studying at UET Lahore. From <strong>Data Structures and Algorithms</strong>, we got practical intuition for hash collisions, circular buffers, binary heaps, graphs, and stable sorting. From <strong>Software Engineering</strong>, we learned how painful tight coupling can be — abstracting role and portal logic into one shared file (<code>js/core/roles.js</code>) eliminated a whole class of mismatched bugs between the frontend and backend. From <strong>Computer Networks and Information Security</strong>, we practiced IPv4/IPv6 normalization, CIDR subnet matching, PCAP binary headers, least-privilege RBAC, and salted password hashing.</p>
    <p>Working as a four-member team also taught us the real value of clear boundaries: splitting data structures, backend security, UI pages, and documentation let everyone contribute without constantly stepping on each other's files. More importantly, seeing a real red spike banner light up because our own Z-Score function crossed its threshold made every lecture formula finally click.</p>
  `,
});

// PAGE 9: Data Structures & Algorithms — CustomHashTable & CircularQueue
addPage({
  section: 'Data Structures and Algorithms',
  subs: ['CustomHashTable (Separate Chaining)', 'CircularQueue (Bounded Ring Buffer)'],
  figs: [],
  body: `<div class="tight-p">
    <h1 class="sec-h1" style="margin-bottom:6px">Data Structures and Algorithms</h1>
    <p>Below we walk through each custom data structure and algorithm inside NetGuard (<code>js/core/dsa.js</code> and mirrored in <code>NetGuard/NetGuard.DSA/</code>), explain why we chose it over a plain array, and show real code straight from our repository.</p>

    <h2 class="sub-h2"><span class="dia">❖</span> 1. CustomHashTable (FNV-1a + Separate Chaining):</h2>
    <p>When live packets arrive every second, we need to look up and update existing bidirectional network flows (like <code>10.0.1.10:443 &lt;-&gt; 192.168.10.12:51234 TCP</code>) almost instantaneously. Scanning an array linearly on every packet would slow down rapidly as traffic grows. So we wrote <code>CustomHashTable</code> using separate chaining — an array of bucket lists starting at capacity 64.</p>
    <p>We chose the <strong>FNV-1a 32-bit hash function</strong> because it distributes IP-and-port strings evenly with simple XOR and integer multiplication operations. Whenever the load factor (<code>count / capacity</code>) reaches <strong>0.75</strong>, the table doubles its bucket array and rehashes all entries automatically. It also tracks <code>collisions</code> so we can measure real collision behavior during our micro-benchmarks.</p>
    <pre class="code">_hash(key) {
  const str = String(key);
  let h = 2166136261;                   // FNV-1a offset basis
  for (let i = 0; i &lt; str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 16777619);         // FNV prime multiplication
  }
  return (h &gt;&gt;&gt; 0) % this.buckets.length;
}
set(key, value) {
  if (this.count / this.buckets.length &gt;= 0.75) this._rehash();
  const bucket = this.buckets[this._hash(key)];
  for (let i = 0; i &lt; bucket.length; i++) {
    if (bucket[i].key === key) { bucket[i].value = value; return; }
  }
  if (bucket.length &gt; 0) this.collisions++;
  bucket.push({ key, value });
  this.count++;
}</pre>
    <p class="code-cap">Code Snippet 1: FNV-1a hash and separate-chaining insert in js/core/dsa.js</p>

    <h2 class="sub-h2"><span class="dia">❖</span> 2. CircularQueue (Bounded Ring Buffer):</h2>
    <p>A live packet monitor cannot keep appending packets forever or the browser tab will eventually run out of memory. If you use a normal JavaScript array and call <code>array.shift()</code> every time it fills up, every single element gets shifted left — wasting <strong>O(n)</strong> work per packet. Instead, our <code>CircularQueue</code> pre-allocates a fixed ring buffer and wraps its <code>head</code> and <code>tail</code> indices using modulo arithmetic (<code>% capacity</code>). Both writing a new packet and overwriting the oldest one run in constant <strong>O(1)</strong> time while keeping track of <code>overwrittenCount</code>.</p>
    <pre class="code">enqueue(item) {
  if (this.count === this.capacity) {
    this.buffer[this.tail] = item;                 // overwrite oldest
    this.head = (this.head + 1) % this.capacity;
    this.tail = (this.tail + 1) % this.capacity;
    this.overwrittenCount++;
    return;
  }
  this.buffer[this.tail] = item;
  this.tail = (this.tail + 1) % this.capacity;
  this.count++;
}</pre>
    <p class="code-cap">Code Snippet 2: Constant-time bounded enqueue in CircularQueue (js/core/dsa.js)</p>
  </div>`,
});

// PAGE 10: MaxHeap, CustomLinkedList, AdjacencyListGraph
addPage({
  section: null,
  subs: ['MaxHeap (Priority Alerts & Top-K)', 'CustomLinkedList', 'AdjacencyListGraph (BFS, DFS, Dijkstra)'],
  figs: [F_TOPOLOGY.f],
  body: `
    <h2 class="sub-h2"><span class="dia">❖</span> 3. MaxHeap (Binary Heap for Priority Alerts &amp; Top-K):</h2>
    <p>During a busy attack, analysts should see the highest-severity, highest-confidence alerts first — not whichever packet happened to arrive last. Our <code>MaxHeap</code> accepts a custom comparator function, which makes it reusable in two completely different spots: as a <strong>max-heap</strong> for ranking top-K alerts and suspicious talkers (<code>O(n + k log n)</code> instead of sorting everything), and inverted as a <strong>min-heap</strong> inside Dijkstra's shortest-path loop! Insert and extract-max both run in <strong>O(log n)</strong>.</p>
    <pre class="code">topK(k) {
  const copy = new MaxHeap(this.compare);
  copy.heap = [...this.heap];
  const out = [];
  for (let i = 0; i &lt; Math.min(k, copy.heap.length); i++) {
    out.push(copy.extractMax());
  }
  return out;
}</pre>
    <p class="code-cap">Code Snippet 3: Non-destructive Top-K extraction in MaxHeap (js/core/dsa.js)</p>

    <h2 class="sub-h2"><span class="dia">❖</span> 4. CustomLinkedList (Doubly-Linked Bounded History):</h2>
    <p>For recent packet/event history lists where new items are frequently prepended at the front and stale ones are trimmed from the tail, we built a doubly-linked <code>CustomLinkedList</code> capped by <code>maxNodes</code> (default 2,000). Both <code>prepend()</code> and <code>removeTail()</code> only rewire two pointer references, guaranteeing <strong>O(1)</strong> updates with zero array copying.</p>

    <h2 class="sub-h2"><span class="dia">❖</span> 5. AdjacencyListGraph (BFS, DFS &amp; Dijkstra's Algorithm):</h2>
    <p>Every communicating host in our campus network is a node, and every observed link is a weighted edge carrying packet count, byte volume, and protocol sets. We modeled it using an adjacency list (<code>Map&lt;nodeId, Map&lt;toId, edge&gt;&gt;</code>) rather than a dense matrix because real network topologies are sparse. From the <strong>Network Topology</strong> page, users can click any source and target node to run <strong>BFS reachability</strong>, <strong>DFS traversal</strong>, or <strong>Dijkstra's shortest path</strong> using our inverted <code>MaxHeap</code>. We explicitly reject negative weights so Dijkstra's greedy invariant can never break.</p>
    ${F_TOPOLOGY.html}
  `,
});

// PAGE 11: Sorting, Searching, FlowEngine & Layered Detection
addPage({
  section: null,
  subs: ['MergeSort & BinarySearch', 'FlowEngine (5-Tuple Bidirectional)', 'Layered Threat Detection'],
  figs: [],
  body: `
    <h2 class="sub-h2"><span class="dia">❖</span> 6. MergeSort &amp; BinarySearch:</h2>
    <p>To sort telemetry tables, evidence snapshots, and alert logs deterministically without risking QuickSort's <strong>O(n²)</strong> worst case on already-ordered timestamps, we wrote a recursive, stable <code>mergeSort(items, compare)</code> guaranteeing <strong>O(n log n)</strong> time in every case (best, average, and worst). Once records or IP ranges are sorted, <code>binarySearch(sortedItems, targetCompare)</code> locates exact matches in <strong>O(log n)</strong> time using unsigned bit-shift midpoint math (<code>(lo + hi) &gt;&gt;&gt; 1</code>) to avoid integer overflow.</p>

    <h2 class="sub-h2"><span class="dia">❖</span> 7. Dual-Stack FlowEngine (js/core/flows.js):</h2>
    <p>In real networking, a request from <code>A → B</code> and its reply from <code>B → A</code> belong to the same conversation. If you count them separately, you double the flow table size. Our <code>buildBidirectionalFlowKey()</code> function normalizes both IPv4 and IPv6 addresses (RFC 5952), compares endpoint tuples lexicographically, and always emits the canonical sorted key so both directions merge cleanly inside our flow table without double-counting packets or bytes.</p>

    <h2 class="sub-h2"><span class="dia">❖</span> 8. Three-Layer Threat Detection Pipeline (js/core/detection.js):</h2>
    <p>Relying on just one rule creates blind spots or noisy false alarms. We layered three independent engines together inside <code>runDetectionPipeline()</code>:</p>
    <table class="tbl">
      <thead><tr><th style="width:24%">Detection Layer</th><th style="width:26%">Key Logic / Math</th><th>Threats Caught &amp; Purpose</th></tr></thead>
      <tbody>
        <tr><td><strong>Rule-Based Engine</strong><br/>(8 configurable rules)</td><td>Sliding time windows + profile factor (Strict 0.65×, Balanced 1.0×, Conservative 1.5×)</td><td>SYN Floods, Horizontal/Vertical Port Scans, DDoS Volume Spikes, Watchlist IPs, RST/ICMP failures, Abnormal packet rate, Malformed TCP flags.</td></tr>
        <tr><td><strong>Z-Score Statistical Engine</strong></td><td><code>z = (observed − μ) / σ</code><br/>Guards zero variance &amp; insufficient samples</td><td>Catches sudden burst deviations from normal campus traffic baseline without raising fake alarms during quiet flat periods.</td></tr>
        <tr><td><strong>Isolation Forest Engine</strong></td><td>Ensemble of random axis-aligned split trees scoring average path length</td><td>Flags unusual multi-dimensional packet/port/byte feature vectors that no static signature rule explicitly predicted.</td></tr>
      </tbody>
    </table>

    <pre class="code">const mean = baselineSamples.reduce((acc, v) =&gt; acc + v, 0) / n;
const variance = baselineSamples.reduce((acc, v) =&gt; acc + (v - mean) ** 2, 0) / n;
const stdDev = Math.sqrt(variance);
if (stdDev &lt; 1e-9) return { zScore: 0, isAnomaly: false, status: 'ZeroVariance' };
const zScore = (observed - mean) / stdDev;</pre>
    <p class="code-cap">Code Snippet 4: Guarded Z-Score computation in js/core/detection.js</p>
  `,
});

// PAGE 12: Complexity Summary, Live Micro-Benchmarks & Design Principles
addPage({
  section: null,
  subs: ['Complexity Summary', 'Measured Micro-Benchmarks', 'Design Principles Used'],
  figs: [],
  body: `<div class="tight-p">
    <h2 class="sub-h2" style="margin-top:0"><span class="dia">❖</span> Complexity Summary:</h2>
    <p>Here <code>n</code> is the number of items/packets, <code>k</code> is the requested Top-K count, <code>V</code> is the number of host nodes, and <code>E</code> is the number of communication links.</p>
    <table class="tbl compact">
      <thead><tr><th style="width:32%">Operation</th><th style="width:30%">Data Structure / Algorithm</th><th style="width:20%">Time Complexity</th><th>Space</th></tr></thead>
      <tbody>
        <tr><td>Insert / Lookup flow key</td><td>CustomHashTable (FNV-1a)</td><td>O(1) avg, O(n) worst</td><td>O(n)</td></tr>
        <tr><td>Append / Overwrite packet</td><td>CircularQueue (ring buffer)</td><td>O(1)</td><td>O(cap)</td></tr>
        <tr><td>Insert / Extract top alert</td><td>MaxHeap (binary heap)</td><td>O(log n)</td><td>O(n)</td></tr>
        <tr><td>Top-K alert extraction</td><td>MaxHeap.topK(k)</td><td>O(n + k log n)</td><td>O(n)</td></tr>
        <tr><td>Prepend / Trim history log</td><td>CustomLinkedList (doubly)</td><td>O(1)</td><td>O(max)</td></tr>
        <tr><td>Host reachability traversal</td><td>AdjacencyListGraph BFS / DFS</td><td>O(V + E)</td><td>O(V + E)</td></tr>
        <tr><td>Shortest network path</td><td>Dijkstra + Min-Heap</td><td>O((V + E) log V)</td><td>O(V)</td></tr>
        <tr><td>Stable evidence table sort</td><td>MergeSort</td><td>O(n log n) all cases</td><td>O(n)</td></tr>
        <tr><td>Sorted record lookup</td><td>BinarySearch</td><td>O(log n)</td><td>O(1)</td></tr>
      </tbody>
    </table>

    <h2 class="sub-h2"><span class="dia">❖</span> Measured Micro-Benchmarks (5,000 Items):</h2>
    <p>Instead of only claiming theoretical speeds, we built <code>runDsaMicroBenchmarks(5000)</code> right inside <code>js/core/dsa.js</code> and ran it on Node.js v22. Here are the honest numbers we measured:</p>
    <table class="tbl compact">
      <thead><tr><th style="width:34%">Benchmark</th><th style="width:16%">Custom (ms)</th><th style="width:16%">Built-in (ms)</th><th>Observation</th></tr></thead>
      <tbody>
        <tr><td>CustomHashTable vs JS Map</td><td>17.534</td><td>2.143</td><td>1,014 collisions, load factor 0.61. Native C++ V8 Map is faster, as expected.</td></tr>
        <tr><td>CircularQueue vs Array.shift()</td><td>1.346</td><td>1.277</td><td>Capacity 512, 4,488 overwrites — O(1) bounded memory with near-native speed.</td></tr>
        <tr><td>MaxHeap Top-10 vs Full Sort</td><td>9.689</td><td>7.121</td><td>Close to V8 Timsort even in pure JS; avoids full ordering for large k-cuts.</td></tr>
        <tr><td>MergeSort vs V8 Timsort</td><td>10.738</td><td>2.599</td><td>Deterministic O(n log n) stability proved cleanly in pure JS.</td></tr>
      </tbody>
    </table>

    <h2 class="sub-h2"><span class="dia">❖</span> Design Principles Used:</h2>
    <ul class="chev">
      <li><strong>Single Source of Truth:</strong> <code>js/core/roles.js</code> defines roles, portals, colors, and the RBAC matrix once and is imported directly by both the browser UI and the Express backend.</li>
      <li><strong>Separation of Concerns:</strong> Pure algorithms live in <code>js/core/</code> with zero DOM calls, so Node.js can unit-test them directly without opening a browser.</li>
      <li><strong>Defense in Depth:</strong> Hiding a button on the frontend is never treated as security. Every protected endpoint re-checks authentication and role middleware (<code>requireAuth</code>, <code>requireOps</code>, <code>requireAdmin</code>) on the server.</li>
      <li><strong>Clean Modularity:</strong> Each of the 15 pages has its own module in <code>js/pages/</code>, mirrored cleanly by the multi-project Clean Architecture structure under <code>/NetGuard/</code>.</li>
      <li><strong>Graceful Edge Handling:</strong> Zero-variance Z-Score baselines, missing Firebase Admin keys on localhost, and read-only DB roles are all handled explicitly instead of crashing.</li>
    </ul>
  </div>`,
});

// PAGE 13: Methodology — Requirements & System Design (Architecture Diagram)
addPage({
  section: 'Methodology',
  subs: ['Requirement Analysis', 'System Design'],
  figs: [F_ARCH.f],
  body: `
    <h1 class="sec-h1">Methodology</h1>
    <p>We built NetGuard step by step instead of trying to code everything in one rushed sprint. We first locked down the core data structures and tests, then built the backend auth and database layer, then assembled the 15 browser pages, and finally hardened role separation and verified every screen visually.</p>

    <h2 class="sub-h2"><span class="dia">❖</span> Requirement Analysis:</h2>
    <p><strong>Functional Requirements:</strong></p>
    <ul class="dot">
      <li>Require valid database-verified login before showing any monitoring screen; provide separate Admin, Analyst, and Viewer portals with strict 1:1 enforcement.</li>
      <li>Allow Admins to approve/reject Viewer access requests, create separate Analyst or staff credentials, assign roles, revoke any session, configure retention, and generate SHA-256 backups.</li>
      <li>Stream dual-stack IPv4/IPv6 traffic, aggregate 5-tuple flows, and detect anomalies via rules, Z-Score, and Isolation Forest.</li>
      <li>Support persistent alert triage, shared incident comments, IP/CIDR firewall blocklists (with <code>iptables</code>, Windows PowerShell, and <code>pfSense</code> rule generation), auto-mitigation rules, traffic playback, and live Speed Test probes.</li>
      <li>Export traffic and alerts to CSV, JSON, summary reports, and real binary Wireshark <code>.pcap</code> files.</li>
    </ul>
    <p><strong>Non-Functional Requirements:</strong></p>
    <ul class="dot">
      <li><strong>Security:</strong> Salted <code>scrypt</code> password hashing, 5-attempt lockout, SHA-256 hashed session tokens, parameterized SQL queries, and zero hardcoded secrets.</li>
      <li><strong>Reliability &amp; Testability:</strong> Automated <code>node:test</code> suite for pure logic plus safe input validation that rejects malformed IP/CIDR or weak passwords with clear feedback.</li>
      <li><strong>Responsiveness &amp; Usability:</strong> Smooth rendering across phone (390px), tablet, and desktop (1440px), plus both dark and light modes.</li>
    </ul>

    <h2 class="sub-h2"><span class="dia">❖</span> System Design:</h2>
    ${F_ARCH.html}
  `,
});

// PAGE 14: Development Process & Three-Portal Authentication
addPage({
  section: null,
  subs: ['Development Process', 'Three-Portal Authentication & Role Separation'],
  figs: [F_ADMIN_LOGIN.f, F_VIEWER_LOGIN.f],
  body: `
    <h2 class="sub-h2"><span class="dia">❖</span> Development Process:</h2>
    <p>Our group divided the build into six clean stages: (1) pure DSA structures and IPv4/IPv6 utilities with unit tests; (2) FlowEngine, CSV/PCAP codecs, and the three-layer detection pipeline; (3) PostgreSQL/Drizzle schema plus Express REST and SSE server; (4) the 15-page pure HTML/CSS/JS frontend with live charts and topology; (5) strict 3-portal RBAC refactoring and Admin-only Analyst provisioning; and (6) scientific logo branding, local-host fixes, Playwright visual QA, and this report.</p>

    <h2 class="sub-h2"><span class="dia">❖</span> Three-Portal Authentication &amp; Role Separation:</h2>
    <p>One of our strongest security decisions was separating logins by role rather than dumping everyone onto one generic form. When a visitor opens NetGuard, they must pick their role portal — and the backend strictly rejects any account that tries to sign into the wrong door (for example, a Viewer trying to log into <code>#/admin-login</code> receives HTTP 403). Self-registration is disabled on both Admin and Analyst portals; only Viewers can submit a pending request that an Admin must approve. Passwords require 10+ characters with upper, lower, digit, and symbol rules, and are stored solely as salted <code>scrypt</code> hashes.</p>
    <div class="two-col">
      ${F_ADMIN_LOGIN.html}
      ${F_VIEWER_LOGIN.html}
    </div>
  `,
});

// PAGE 15: Analyst Login + Viewer vs Analyst Consoles
addPage({
  section: null,
  subs: ['Analyst Portal & Console Distinctions'],
  figs: [F_ANALYST_LOGIN.f, F_VIEWER_DASH.f, F_ANALYST_DASH.f],
  body: `
    <p>Adding a dedicated <strong>Analyst</strong> tier solved a real security tradeoff: giving interns or SOC responders full Admin access just so they can triage alerts or block an IP is risky, while locking them into read-only Viewer mode stops them from doing their job. Color-coding the entire console — <strong>sky-blue</strong> for Admin, <strong>amber</strong> for Analyst, and <strong>emerald</strong> for Viewer — also makes it immediately obvious during class demos which role is signed in.</p>
    ${F_ANALYST_LOGIN.html}
    <div class="two-col">
      ${F_VIEWER_DASH.html}
      ${F_ANALYST_DASH.html}
    </div>
  `,
});

// PAGE 16: Live Monitoring & Traffic Analysis
addPage({
  section: null,
  subs: ['Live Monitoring & Traffic Analysis'],
  figs: [F_LIVE_MON.f, F_TRAFFIC_AN.f],
  body: `
    <h2 class="sub-h2"><span class="dia">❖</span> Module Interaction — Monitoring &amp; Analysis:</h2>
    <p>Every packet emitted by the live ambient stream, burst generator, or Simulation Lab enters a single shared pipeline. First, IP addresses are normalized to dual-stack IPv4/IPv6 form and merged into <code>FlowEngine</code> via <code>CustomHashTable</code>. Next, the bounded <code>CircularQueue</code> and <code>CustomLinkedList</code> update the packet feed shown in <strong>Live Monitoring</strong>. From there, <strong>Traffic Analysis</strong> aggregates protocol shares, directional ratios (inbound, outbound, internal), packet size histograms, and top talkers dynamically with zero static placeholder charts.</p>
    ${F_LIVE_MON.html}
    ${F_TRAFFIC_AN.html}
  `,
});

// PAGE 17: Threat Detection & Alerts Center
addPage({
  section: null,
  subs: ['Threat Detection & Alerts Center'],
  figs: [F_THREAT_DET.f, F_ALERTS.f],
  body: `
    <p>On the <strong>Threat Detection</strong> page, all eight configurable signature rules sit side by side with the live Z-Score baseline statistics and Isolation Forest anomaly score metrics. Whenever any detector fires, it inserts the alert into our <code>MaxHeap</code> so Critical and High-priority threats jump straight to the top of the <strong>Alerts Center</strong>. Analysts and Admins can acknowledge, investigate, resolve, mark false positives, attach incident playbook notes, or export evidence — and every triage update broadcasts live via Server-Sent Events (<code>/api/events</code>) to all other open browser tabs.</p>
    ${F_THREAT_DET.html}
    ${F_ALERTS.html}
  `,
});

// PAGE 18: Devices Intelligence & Speed Test
addPage({
  section: null,
  subs: ['Devices Intelligence & WiFi Speed Test'],
  figs: [F_DEVICES.f, F_SPEED.f],
  body: `
    <p>The <strong>Devices &amp; Intelligence</strong> page summarizes our 28-device campus fleet — servers, gateways, Wi-Fi APs, lab PCs, printers, and IoT sensors — with live health status, packet counts, active protocols, and calculated risk scores. Next to it, our built-in <strong>WiFi &amp; Speed Test</strong> tool probes real authenticated Express endpoints (<code>/api/network/speedtest/ping</code>, <code>/download</code>, and <code>/upload</code>) to report latency, jitter, download throughput, and upload throughput for any role.</p>
    ${F_DEVICES.html}
    ${F_SPEED.html}
  `,
});

// PAGE 19: Traffic Playback & Reports History
addPage({
  section: null,
  subs: ['Traffic Playback & Reports History'],
  figs: [F_PLAYBACK.f, F_REPORTS.f],
  body: `
    <p>During an investigation or a class viva, being able to pause and replay an incident is huge. <strong>Traffic Playback</strong> lets users scrub back through recorded sessions step by step, while <strong>Reports &amp; History</strong> lists every capture saved to PostgreSQL and generates downloadable CSV tables, JSON snapshots, and genuine binary Wireshark <code>.pcap</code> captures (with full IPv4/IPv6 headers verified in our unit tests).</p>
    ${F_PLAYBACK.html}
    ${F_REPORTS.html}
  `,
});

// PAGE 20: Firewall & Auto-Mitigation
addPage({
  section: null,
  subs: ['Firewall & Auto-Mitigation (SOC Ops)'],
  figs: [F_FIREWALL.f, F_MITIGATE.f],
  body: `
    <p>Inside the <strong>SOC Operations</strong> section (unlocked for Admin and Analyst, read-only for Viewer), the <strong>Firewall &amp; Blocking</strong> page keeps a persistent IP/CIDR blocklist in PostgreSQL, suggests offending sources straight from live alerts, and generates copy-ready commands for <strong>Linux <code>iptables</code>/<code>ip6tables</code></strong>, <strong>Windows Firewall PowerShell</strong>, and <strong>pfSense</strong>. The <strong>Auto-Mitigation</strong> page adds configurable threshold rules (packets per second, SYN burst, distinct destination ports) with TTL options so the platform can either recommend a block or contain a burst automatically.</p>
    ${F_FIREWALL.html}
    ${F_MITIGATE.html}
  `,
});

// PAGE 21: Simulation Lab & Presentation Mode
addPage({
  section: null,
  subs: ['Simulation Lab & Presentation Mode'],
  figs: [F_SIM_LAB.f, F_PRESENT.f],
  body: `
    <p>We built <strong>Simulation Lab</strong> and <strong>Presentation Mode</strong> specifically so a live demo never depends on hoping an attack happens at the right second. Simulation Lab injects controlled scenarios — Normal Baseline, Port Scan, SYN Flood, DDoS Spike, Watchlist IP, Device Failure, or Protocol Anomaly — at adjustable speeds. Presentation Mode wraps the whole story into five guided automated stages (<em>Normal Baseline → Port Scan Recon → SYN Flood Spike → Auto Firewall Block → Recovery &amp; Calm</em>) with presenter talking points right on screen.</p>
    ${F_SIM_LAB.html}
    ${F_PRESENT.html}
  `,
});

// PAGE 22: Admin Settings, Staff Provisioning & RBAC Matrix
addPage({
  section: null,
  subs: ['Admin Settings, RBAC Matrix & Final Integration'],
  figs: [F_SETTINGS_TOP.f, F_SETTINGS_RBAC.f],
  body: `
    <p>The <strong>Settings</strong> page is the governance center of NetGuard. Admins can toggle theme/accent preferences, configure data retention policies, approve or reject pending Viewer requests, revoke active device sessions, review the SQL auth audit activity log, and generate SHA-256 verified backups. Crucially, the <strong>Provision Analyst or Staff Account</strong> form calls <code>POST /api/users/create</code> so Admins can issue separate Analyst credentials securely without enabling public staff sign-ups.</p>
    ${F_SETTINGS_TOP.html}
    ${F_SETTINGS_RBAC.html}
  `,
});

// PAGE 23: Final Integration & Scripting (Frontend Core)
addPage({
  section: 'Scripting',
  subs: ['Final Integration', 'Core JavaScript Modules (js/core/)'],
  figs: [],
  body: `
    <h2 class="sub-h2"><span class="dia">❖</span> Final Integration:</h2>
    <p>On startup, <code>server.js</code> loads environment variables via <code>import 'dotenv/config'</code> on line 1, checks PostgreSQL tables via <code>ensureDatabaseSchema()</code> (skipping DDL cleanly on least-privilege hosted accounts and auto-creating tables on empty local databases), mounts Vite middleware in dev or static <code>dist/</code> assets in production, and listens on <code>http://localhost:3000</code>.</p>

    <h1 class="sec-h1" style="margin-top:16px">Scripting</h1>
    <p>Below is a concise map of the actual files that make up NetGuard, grouped by responsibility.</p>

    <h2 class="sub-h2"><span class="dia">❖</span> Core Algorithms &amp; Logic (<code>js/core/</code>):</h2>
    <table class="tbl compact">
      <thead><tr><th style="width:30%">File</th><th>Purpose</th></tr></thead>
      <tbody>
        <tr><td><code>js/core/dsa.js</code></td><td>All custom structures: <code>CustomHashTable</code>, <code>CircularQueue</code>, <code>MaxHeap</code>, <code>CustomLinkedList</code>, <code>AdjacencyListGraph</code> (BFS/DFS/Dijkstra), <code>mergeSort</code>, <code>binarySearch</code>, and micro-benchmarks.</td></tr>
        <tr><td><code>js/core/flows.js</code></td><td>Bidirectional 5-tuple <code>FlowEngine</code> merging IPv4/IPv6 request/reply traffic without double-counting.</td></tr>
        <tr><td><code>js/core/detection.js</code></td><td>8 configurable detection rules, guarded <code>computeZScore</code>, <code>IsolationForestEngine</code>, and <code>runDetectionPipeline</code>.</td></tr>
        <tr><td><code>js/core/ip.js</code></td><td>IPv4/IPv6 validation, RFC 5952 expansion/normalization, CIDR containment, subnet derivation, and port-based protocol lookup.</td></tr>
        <tr><td><code>js/core/csv.js</code></td><td>CSV parser, automatic header mapping, validation with transparent error counts, duplicate suppression, and CSV export.</td></tr>
        <tr><td><code>js/core/pcap.js</code></td><td>Pure-JS binary Wireshark <code>.pcap</code> encoder and decoder supporting IPv4 TCP/UDP and IPv6 frames.</td></tr>
        <tr><td><code>js/core/roles.js</code></td><td>Shared single-source-of-truth RBAC, portal metadata, 1:1 portal checks, and access matrix rows (used on both client &amp; server).</td></tr>
        <tr><td><code>js/core/security.js</code></td><td>Client-side permission helpers, password strength checks, salt generation, and audit entry formatting.</td></tr>
        <tr><td><code>js/core/intelligence.js</code></td><td>Campus device profiles, health score calculation, and incident playbook templates.</td></tr>
        <tr><td><code>js/core/simulator.js</code></td><td>Deterministic baseline, ambient traffic, and 7 attack/anomaly scenario generators.</td></tr>
        <tr><td><code>js/core/netguard.test.js</code></td><td>14 automated unit tests run via <code>node --test js/core/netguard.test.js</code>.</td></tr>
      </tbody>
    </table>
  `,
});

// PAGE 24: Scripting — Backend, UI Pages & Parallel C# Solution
addPage({
  section: null,
  subs: ['Express Backend & Database (src/)', 'UI Components & Pages (js/)', 'Parallel C# .NET 8 Solution'],
  figs: [],
  body: `
    <h2 class="sub-h2"><span class="dia">❖</span> Express Server &amp; PostgreSQL Layer (<code>server.js</code>, <code>src/</code>):</h2>
    <table class="tbl compact">
      <thead><tr><th style="width:32%">File</th><th>Purpose</th></tr></thead>
      <tbody>
        <tr><td><code>server.js</code></td><td>Express API host with 32 REST endpoints, SSE live stream (<code>/api/events</code>), Speed Test probes, and Vite/static hosting.</td></tr>
        <tr><td><code>src/db/index.js</code></td><td>Loads <code>.env</code> early and creates the PostgreSQL pool (supports <code>SQL_*</code> fields or <code>DATABASE_URL</code> + optional SSL).</td></tr>
        <tr><td><code>src/db/schema.js</code> &amp; <code>.ts</code></td><td>Drizzle table definitions for all 8 tables (runtime JS schema synced with migration TS metadata).</td></tr>
        <tr><td><code>src/db/ensureSchema.js</code></td><td>Probes required tables/columns on startup and runs idempotent DDL on empty local PostgreSQL databases.</td></tr>
        <tr><td><code>src/db/users.js</code></td><td>Salted <code>scrypt</code> hashing, 5-try lockout, strict 1:1 portal checks, Google upsert, Admin staff provisioning, sessions, and audit logs.</td></tr>
        <tr><td><code>src/db/captures.js</code></td><td>Saving, listing, deleting capture sessions, batch-inserting traffic records, and syncing alerts.</td></tr>
        <tr><td><code>src/db/securityOps.js</code></td><td>Persistent alert triage, shared comment threads, firewall blocklist CRUD, and active session revocation.</td></tr>
        <tr><td><code>src/middleware/auth.js</code></td><td><code>requireAuth</code>, <code>requireOps</code>, and <code>requireAdmin</code> Express middleware using shared <code>roles.js</code>.</td></tr>
        <tr><td><code>src/lib/sse.js</code> &amp; <code>firebase-admin.js</code></td><td>Real-time SSE client registry/broadcaster and graceful optional Firebase Admin token verifier.</td></tr>
      </tbody>
    </table>

    <h2 class="sub-h2"><span class="dia">❖</span> Browser UI &amp; Parallel C# .NET 8 Solution:</h2>
    <table class="tbl compact">
      <thead><tr><th style="width:32%">Directory / File</th><th>Purpose</th></tr></thead>
      <tbody>
        <tr><td><code>js/components/</code></td><td><code>loginView.js</code> (3-portal auth), <code>shell.js</code> (3-tier nav, command palette), <code>charts.js</code>, and <code>roleUi.js</code>.</td></tr>
        <tr><td><code>js/pages/</code> (15 files)</td><td>One dedicated module per page: Dashboard, Live Monitoring, Speed Test, Traffic Analysis, Playback, Presentation Mode, Threat Detection, Alerts Center, Topology, Devices, Reports, Firewall, Auto-Mitigation, Simulation Lab, and Settings.</td></tr>
        <tr><td><code>js/state.js</code>, <code>dom.js</code>, <code>main.js</code></td><td>App state store, SSE listener, HTML escaping, scientific logo renderer, and router bootstrap.</td></tr>
        <tr><td><code>NetGuard/NetGuard.sln</code></td><td>Parallel Clean Architecture C# .NET 8 solution (Domain, Shared, DSA, PacketCapture, Detection, Analytics, Security, Reporting, Infrastructure with SQL Server T-SQL schema, Application, ASP.NET Core Web host, WPF desktop UI, xUnit tests, and WiX installer).</td></tr>
      </tbody>
    </table>
  `,
});

// PAGE 25: Testing and Results (14/14 Automated + Manual Checklist)
addPage({
  section: 'Testing and Results',
  subs: ['Automated Unit Tests (14/14 Passing)', 'Manual Test Checklist'],
  figs: [],
  body: `
    <h1 class="sec-h1">Testing and Results</h1>
    <h2 class="sub-h2"><span class="dia">❖</span> Automated Unit Test Suite (<code>node --test js/core/netguard.test.js</code>):</h2>
    <p>Every core module was tested automatically without relying on a browser. All <strong>14 of 14</strong> unit tests pass consistently in under 0.5 seconds.</p>
    <table class="tbl compact">
      <thead><tr><th style="width:6%">#</th><th style="width:24%">Module</th><th>What the Test Verifies</th><th style="width:12%">Status</th></tr></thead>
      <tbody>
        <tr><td>1</td><td>CustomHashTable</td><td>Insert, automatic resize on 0.75 load factor, retrieve, and delete.</td><td class="pass">PASS</td></tr>
        <tr><td>2</td><td>CircularQueue</td><td>Bounded capacity enforcement and clean oldest-entry overwrite.</td><td class="pass">PASS</td></tr>
        <tr><td>3</td><td>MaxHeap</td><td>Highest-priority extraction and accurate non-destructive Top-K.</td><td class="pass">PASS</td></tr>
        <tr><td>4</td><td>CustomLinkedList</td><td>Node count capping and insertion order preservation.</td><td class="pass">PASS</td></tr>
        <tr><td>5</td><td>AdjacencyListGraph</td><td>BFS, DFS, and Dijkstra shortest path with non-negative weights.</td><td class="pass">PASS</td></tr>
        <tr><td>6</td><td>Sort &amp; Search</td><td>Deterministic MergeSort ordering and BinarySearch lookup.</td><td class="pass">PASS</td></tr>
        <tr><td>7</td><td>IPv4 / IPv6 Utility</td><td>Dual-stack normalization, CIDR containment, and subnet derivation.</td><td class="pass">PASS</td></tr>
        <tr><td>8</td><td>CSV Codec</td><td>Row validation, transparent error reporting, and duplicate suppression.</td><td class="pass">PASS</td></tr>
        <tr><td>9</td><td>FlowEngine</td><td>Bidirectional 5-tuple merging without double-counting.</td><td class="pass">PASS</td></tr>
        <tr><td>10</td><td>Z-Score Engine</td><td>Insufficient samples, zero variance, and genuine anomaly spikes.</td><td class="pass">PASS</td></tr>
        <tr><td>11</td><td>Detection Pipeline</td><td>Catches SYN Flood &amp; Port Scan; Isolation Forest outputs real scores.</td><td class="pass">PASS</td></tr>
        <tr><td>12</td><td>Security</td><td>RBAC enforcement, salted hashing, approval gate, and 5-try lockout.</td><td class="pass">PASS</td></tr>
        <tr><td>13</td><td>PCAP Codec</td><td>Round-trips IPv4 TCP/SYN, UDP/DNS, IPv6 HTTPS; rejects bad headers.</td><td class="pass">PASS</td></tr>
        <tr><td>14</td><td>Roles Abstraction</td><td>Strict 1:1 Admin, Analyst, and Viewer portal routing &amp; mismatch errors.</td><td class="pass">PASS</td></tr>
      </tbody>
    </table>

    <h2 class="sub-h2"><span class="dia">❖</span> Manual End-to-End Test Cases (by Module):</h2>
    <table class="tbl compact">
      <thead><tr><th>Module</th><th style="width:16%">Cases</th><th>Module</th><th style="width:16%">Cases</th></tr></thead>
      <tbody>
        <tr><td>3-Portal Auth &amp; Lockout</td><td>9</td><td>Traffic Playback &amp; Reports</td><td>6</td></tr>
        <tr><td>Dashboard &amp; Themes</td><td>6</td><td>WiFi / Speed Test</td><td>4</td></tr>
        <tr><td>Live Monitoring &amp; Spikes</td><td>8</td><td>Firewall &amp; Auto-Mitigation</td><td>7</td></tr>
        <tr><td>Traffic Analysis &amp; Detection</td><td>7</td><td>Simulation Lab &amp; Presentation</td><td>6</td></tr>
        <tr><td>Alerts Center &amp; Comments</td><td>7</td><td>Admin Settings, RBAC &amp; Provisioning</td><td>8</td></tr>
        <tr><td>Topology &amp; Devices</td><td>6</td><td><strong>Total Manual Cases Verified</strong></td><td><strong>74</strong></td></tr>
      </tbody>
    </table>
  `,
});

// PAGE 26: Problems We Met + Performance Observations
addPage({
  section: null,
  subs: ['Problems We Met and How We Solved Them', 'Performance Observations'],
  figs: [],
  body: `
    <h2 class="sub-h2"><span class="dia">❖</span> Problems We Met and How We Solved Them:</h2>
    <p>No real project works perfectly on the first run. Here are five honest problems we ran into while building NetGuard and how we fixed each one:</p>
    <ul class="chev">
      <li><strong>Database schema drift crash:</strong> When we added the <code>portal</code> tracking columns to <code>src/db/schema.ts</code> and PostgreSQL, we forgot to mirror them inside the runtime JavaScript file <code>src/db/schema.js</code>. Loading the auth activity log threw <code>TypeError: Cannot convert undefined or null to object</code>. We synced all three columns into <code>schema.js</code> and verified 21 audit rows loaded cleanly.</li>
      <li><strong>Localhost <code>.env</code> loading order:</strong> When preparing the repo to run locally on a laptop, PostgreSQL variables came back <code>undefined</code> because ES module imports run before <code>dotenv.config()</code> on line 47 of <code>server.js</code>. Moving <code>import 'dotenv/config'</code> to line 1 (and into <code>src/db/index.js</code>) fixed local startup immediately.</li>
      <li><strong>Permission denied (42501) on hosted Cloud SQL:</strong> Our automatic table creator ran <code>CREATE TABLE IF NOT EXISTS</code> on startup, which worked for local superusers but failed on Cloud SQL's least-privilege runtime role. We updated <code>ensureSchema.js</code> to probe existing tables first and skip DDL whenever the schema is already in place.</li>
      <li><strong>Duplicate logo on small phone screens:</strong> While checking the login page at <code>390px</code> width in Playwright, we noticed the desktop card logo was appearing right beneath the mobile brand header. A single responsive CSS rule hiding <code>.login-card-brand</code> below <code>1024px</code> cleaned it up completely.</li>
      <li><strong>Strict portal mismatch during automated demos:</strong> Our own 1:1 portal check blocked automated login switches whenever the previous session lingered on <code>#/admin-login</code>. Explicitly clearing cookies and navigating directly to <code>#/viewer-login</code> and <code>#/analyst-login</code> confirmed our backend protection was genuinely working!</li>
    </ul>

    <h2 class="sub-h2"><span class="dia">❖</span> Performance Observations:</h2>
    <p>On the 28-device campus topology and live streaming view, updates render smoothly without lag in both Chrome and Edge — even during sudden SYN flood spikes and 5-stage Presentation Mode runs. Our <code>CircularQueue</code> kept browser memory bounded even after 4,488 overwrites, and our <code>npm run lint</code> syntax check plus 14 unit tests complete in under a second. While native C++ implementations inside V8 (<code>Map</code> and Timsort) beat pure JavaScript loops in raw milliseconds on 5,000 items, our hand-written structures behave cleanly within predictable asymptotic bounds and stay fast enough for live SOC interaction.</p>
  `,
});

// PAGE 27: Conclusion, What We Learned, Limitations & Future Work
addPage({
  section: 'Conclusion of Project',
  subs: ['What We Learned', 'Limitations', 'Future Work'],
  figs: [],
  body: `<div class="tight-p">
    <h1 class="sec-h1" style="margin-bottom:6px">Conclusion of Project</h1>
    <p>NetGuard started as a Data Structures and Algorithms assignment and grew into the largest, most realistic application any of us has built so far. Looking back, every goal we set at the beginning works in the live app:</p>
    <ul class="chev">
      <li>All core data structures (hash table, circular queue, binary max-heap, doubly-linked list, adjacency-list graph, merge sort, and binary search) are hand-written and actively drive real monitoring, ranking, and routing screens.</li>
      <li>Three detection layers work together to catch floods, port scans, volume bursts, and unusual patterns with clear explanations instead of mysterious black-box warnings.</li>
      <li>Mandatory database-verified login with three separate role portals (Admin, Analyst, Viewer) protects the console with salted <code>scrypt</code> hashes, lockout rules, and active session revocation.</li>
      <li>Class presentations are painless thanks to the Simulation Lab, sudden spike banner, Speed Test, PCAP export, and 5-stage automated Presentation Mode.</li>
      <li>Both automated tests (14/14 passing) and manual checks (74 cases) confirmed clean behavior across desktop and mobile viewports.</li>
    </ul>

    <h2 class="sub-h2"><span class="dia">❖</span> What We Learned:</h2>
    <p>The biggest lesson was that data structures stop feeling abstract the moment they have a real job. Explaining why a hash table resizes at a 0.75 load factor is completely different once you actually watch collision counts change on 5,000 IP keys. We also learned how much cleaner team collaboration becomes when you isolate pure logic from UI code, keep role rules in one shared module, and test early on both desktop and phone widths — and we learned to own and fix real bugs transparently instead of hiding them.</p>

    <h2 class="sub-h2"><span class="dia">❖</span> Limitations:</h2>
    <ul class="dot">
      <li>Packet capture in the Linux cloud container uses our deterministic simulator; live hardware sniffing via Npcap/SharpPcap requires a Windows host with elevated capture privileges.</li>
      <li>Hosted Cloud SQL provisions PostgreSQL, so the running web app uses PostgreSQL via Drizzle while the companion T-SQL SQL Server schema and repositories live in the C# .NET 8 solution.</li>
      <li>Two-factor authentication (2FA) and email verification links are not implemented yet.</li>
      <li>Real-time Server-Sent Events (<code>/api/events</code>) live in memory on a single server process rather than a distributed message broker like Redis.</li>
      <li>The WPF desktop client (<code>NetGuard.Presentation.WPF</code>) and WiX <code>.msi</code> installer require Windows 10/11 to compile.</li>
    </ul>

    <h2 class="sub-h2"><span class="dia">❖</span> Future Work:</h2>
    <ul class="chev">
      <li>Add email-based account verification, password reset flows, and optional TOTP two-factor authentication (2FA).</li>
      <li>Connect the live sensor agent directly to real network interfaces (Npcap on Windows, <code>libpcap</code> on Linux) to ingest physical campus lab traffic.</li>
      <li>Replace in-memory SSE broadcasting with Redis Pub/Sub so multiple backend instances stay synchronized at scale.</li>
      <li>Expand the machine-learning layer with persisted online Isolation Forest models and historical drift comparison across weeks.</li>
      <li>Package the Windows desktop edition and add automated end-to-end Playwright CI checks on every GitHub push.</li>
    </ul>
  </div>`,
});

// PAGE 28: UML Class Diagram (Left Half)
addPage({
  section: 'UML Class Diagram',
  subs: [],
  figs: [F_CLASS_L.f],
  body: `
    <h1 class="sec-h1">UML Class Diagram</h1>
    <p>To keep every class name, field, and method readable when printed, we split our UML Class Diagram into two zoomed halves (left and right) followed by the complete overview on the next page. It maps the browser store, Express API, shared role configuration, database repositories, FlowEngine, DetectionPipeline, Isolation Forest scorer, and all hand-written DSA classes.</p>
    ${F_CLASS_L.html}
  `,
});

// PAGE 29: UML Class Diagram (Right Half)
addPage({
  section: null,
  subs: [],
  figs: [F_CLASS_R.f],
  body: `
    <h2 class="sub-h2"><span class="dia">❖</span> UML Class Diagram (Right Half):</h2>
    <p>Continuation of the NetGuard class diagram covering <code>RolePortalConfig</code>, <code>DatabaseRepositories</code>, <code>IsolationForestEngine</code>, <code>IpUtils &amp; PcapCodec</code>, <code>CustomLinkedList</code>, and <code>AdjacencyListGraph</code>.</p>
    ${F_CLASS_R.html}
  `,
});

// PAGE 30: Complete UML Class Diagram
addPage({
  section: null,
  subs: [],
  figs: [F_CLASS_ALL.f],
  body: `
    <h2 class="sub-h2"><span class="dia">❖</span> Complete UML Class Diagram Overview:</h2>
    <p>Full end-to-end view showing how all NetGuard layers connect together cleanly across both the JavaScript runtime and the parallel C# .NET 8 solution.</p>
    <div style="margin-top:34px">${F_CLASS_ALL.html}</div>
  `,
});

// PAGE 31: Use Case Diagram
addPage({
  section: 'Use Case Diagram',
  subs: [],
  figs: [F_USECASE.f],
  body: `
    <h1 class="sec-h1">Use Case Diagram</h1>
    <p>This Use Case Diagram summarizes who interacts with NetGuard and exactly what each role is allowed to do. Notice the clear boundary between <strong>Admin</strong> (full system governance, user provisioning, retention, backups), <strong>SOC Analyst</strong> (triage, firewall, auto-mitigation, simulations), and <strong>Viewer</strong> (read-only monitoring, topology, speed test, exports, comments, and viewer access requests), alongside the internal <strong>Detection Engine</strong> and <strong>Database</strong> actors.</p>
    <div style="margin-top:16px">${F_USECASE.html}</div>
  `,
});

// PAGE 32: Swimlane Activity Diagram
addPage({
  section: 'Activity Diagram',
  subs: [],
  figs: [F_ACTIVITY.f],
  body: `
    <h1 class="sec-h1">Activity Diagram</h1>
    <p>This swimlane Activity Diagram traces one complete NetGuard session from opening the three-portal login gateway through salted <code>scrypt</code> verification, live packet capture and <code>FlowEngine</code> aggregation, three-layer anomaly detection, <code>MaxHeap</code> alert ranking, triage/firewall containment, database persistence, and final CSV/PCAP report export.</p>
    <div style="margin-top:10px">${F_ACTIVITY.html}</div>
  `,
});

// =========================================================================
// BUILD EXACT TOC & TABLE OF FIGURES FROM ACTUAL PAGE INDICES!
// =========================================================================
const tocRows = [];
const figRows = [];

let seqFigNum = 0;
pages.forEach((p, idx) => {
  const pageNum = contentStartPage + idx;
  if (p.section) tocRows.push({ level: 1, label: p.section, page: pageNum });
  for (const s of p.subs) tocRows.push({ level: 2, label: s, page: pageNum });
  for (const f of p.figs) {
    seqFigNum++;
    const oldNum = f.n;
    p.body = p.body.replace(
      `<figcaption>Figure ${oldNum}: ${f.caption}</figcaption>`,
      `<figcaption>Figure ${seqFigNum}: ${f.caption}</figcaption>`
    );
    figRows.push({ num: seqFigNum, caption: f.caption, page: pageNum });
  }
});

const tocHalf = Math.ceil(tocRows.length / 2);
const tocPage1Rows = tocRows.slice(0, tocHalf);
const tocPage2Rows = tocRows.slice(tocHalf);

function renderTocLines(rows) {
  return rows.map((r) =>
    r.level === 1
      ? `<div class="toc-l1"><span>${r.label}</span><span class="dots"></span><span class="pg">${r.page}</span></div>`
      : `<div class="toc-l2"><span><span class="dia-sm">❖</span> ${r.label}</span><span class="dots"></span><span class="pg">${r.page}</span></div>`
  ).join('');
}

function renderFigLines(rows) {
  return rows.map((f) =>
    `<div class="tof-line"><span>Figure ${f.num}: ${f.caption}</span><span class="dots"></span><span class="pg">${f.page}</span></div>`
  ).join('');
}

const totalPages = contentStartPage + pages.length - 1;

function wrapPage(num, innerHtml, extraClass = '') {
  return `<section class="report-page ${extraClass}" data-page="${num}">
    <div class="page-inner">${innerHtml}</div>
    <div class="page-num">${num}</div>
  </section>`;
}

const coverHtml = wrapPage(1, `
  <div class="cover">
    <h1 class="cover-title">Project Report</h1>
    <div class="cover-proj">Project Title: NetGuard</div>
    <div class="cover-sub">Intelligent Network Monitoring, Traffic Analytics &amp; Threat Detection System</div>
    <img src="${uetLogo}" class="cover-uet" alt="UET Lahore logo"/>
    <div class="cover-course">Data Structures &amp; Algorithms</div>
    <div class="cover-kind">Final Project</div>
    <div class="cover-session">Session: 2025 – 2029</div>
    <div class="cover-sec">Section A</div>

    <div class="cover-label">Submitted To</div>
    <div class="cover-sir">Sir Nazir</div>

    <div class="cover-label" style="margin-top:24px">Submitted By:</div>
    <table class="cover-team">
      <tr><td>AHMAD MALIK</td><td>2025-SE-29</td></tr>
      <tr><td>ALI HAMZA</td><td>2025-SE-24</td></tr>
      <tr><td>FARIYA IRFAN</td><td>2025-SE-9</td></tr>
      <tr><td>RIDA FATIMA</td><td>2025-SE-10</td></tr>
    </table>

    <div class="cover-ng-row">
      <img src="${ngLogo}" class="cover-ng-logo" alt="NetGuard logo"/>
      <span>NetGuard Security Console · Built with Pure HTML/CSS/JS, PostgreSQL &amp; C# .NET 8</span>
    </div>

    <div class="cover-uni">University of Engineering and Technology Lahore</div>
    <div class="cover-dept">Institute of Data Science</div>
  </div>
`, 'cover-page');

const tocHtml1 = wrapPage(2, `
  <h1 class="sec-h1" style="margin-bottom:14px">Table of Contents</h1>
  <div class="toc-wrap">${renderTocLines(tocPage1Rows)}</div>
`);

const tocHtml2 = wrapPage(3, `
  <h1 class="sec-h1" style="margin-bottom:14px">Table of Contents (continued)</h1>
  <div class="toc-wrap">${renderTocLines(tocPage2Rows)}</div>
`);

const tofHtml = wrapPage(4, `
  <h1 class="sec-h1" style="margin-bottom:12px">Table of Figures</h1>
  <div class="tof-wrap">${renderFigLines(figRows)}</div>
`);

const bodyPagesHtml = pages.map((p, idx) => wrapPage(contentStartPage + idx, p.body)).join('\n');

const finalHtml = `<!doctype html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<title>NetGuard — DSA Project Report</title>
<style>
  @page { size: A4 portrait; margin: 0; }
  * { box-sizing: border-box; }
  html, body {
    margin: 0; padding: 0; background: #fff;
    font-family: "Liberation Serif", Georgia, "Times New Roman", serif;
    color: #111;
    -webkit-print-color-adjust: exact;
    print-color-adjust: exact;
  }
  .report-page {
    position: relative;
    width: 210mm;
    height: 296.5mm;
    padding: 8mm;
    page-break-after: always;
    break-after: page;
    background: #fff;
  }
  .report-page:last-child { page-break-after: auto; }
  .report-page::before {
    content: "";
    position: absolute;
    inset: 7mm;
    border: 2.2pt solid #000;
    pointer-events: none;
  }
  .page-inner {
    position: relative;
    padding: 13mm 15mm 14mm 15mm;
    height: 100%;
    overflow: hidden;
    font-size: 10.6pt;
    line-height: 1.46;
  }
  .page-num {
    position: absolute;
    bottom: 10.5mm;
    left: 0; right: 0;
    text-align: center;
    font-size: 10pt;
    color: #222;
  }

  /* Cover */
  .cover {
    text-align: center;
    padding-top: 8mm;
  }
  .cover-title { font-size: 31pt; font-weight: 700; margin: 0 0 18px; letter-spacing: -0.3px; }
  .cover-proj { font-size: 18pt; font-weight: 700; margin-bottom: 6px; }
  .cover-sub { font-size: 13.5pt; font-weight: 700; margin-bottom: 18px; color: #1e293b; }
  .cover-uet { width: 158px; height: auto; margin: 6px auto 16px; display: block; }
  .cover-course { font-size: 17pt; font-weight: 700; margin-bottom: 10px; }
  .cover-kind { font-size: 14pt; font-weight: 700; margin-bottom: 4px; }
  .cover-session { font-size: 10.5pt; color: #333; margin-bottom: 8px; }
  .cover-sec { font-size: 14pt; font-weight: 700; margin-bottom: 24px; }
  .cover-label { font-size: 13pt; font-weight: 700; text-decoration: underline; margin-bottom: 5px; }
  .cover-sir { font-size: 12.5pt; font-weight: 700; }
  .cover-team {
    margin: 10px auto 22px;
    width: 78%;
    border-collapse: collapse;
    font-size: 12pt;
    font-weight: 500;
  }
  .cover-team td { padding: 5px 10px; text-align: left; }
  .cover-team td:last-child { text-align: right; font-variant-numeric: tabular-nums; }
  .cover-ng-row {
    display: inline-flex;
    align-items: center;
    gap: 10px;
    padding: 6px 14px;
    border: 1px solid #cbd5e1;
    border-radius: 999px;
    background: #f8fafc;
    font-size: 8.8pt;
    color: #334155;
    margin-bottom: 24px;
  }
  .cover-ng-logo { width: 24px; height: 24px; border-radius: 6px; object-fit: cover; }
  .cover-uni { font-size: 14.5pt; font-weight: 700; margin-top: 8px; }
  .cover-dept { font-size: 12.5pt; font-weight: 700; margin-top: 6px; }

  /* Headings & Body */
  .sec-h1 {
    font-size: 18pt;
    font-weight: 700;
    color: #4f81bd;
    margin: 0 0 10px;
    letter-spacing: -0.2px;
  }
  .sub-h2 {
    font-size: 12.4pt;
    font-weight: 700;
    color: #111;
    margin: 13px 0 6px;
  }
  .dia { color: #111; margin-right: 4px; font-size: 11pt; }
  .dia-sm { font-size: 8.5pt; color: #334155; margin-right: 4px; }
  p {
    margin: 0 0 8.5px;
    text-align: justify;
    text-indent: 14px;
  }
  p.code-cap {
    text-indent: 0;
    text-align: center;
    font-style: italic;
    font-size: 8.8pt;
    color: #475569;
    margin: 3px 0 10px;
  }
  code {
    font-family: "Liberation Mono", "Courier New", monospace;
    font-size: 8.8pt;
    background: #f1f5f9;
    padding: 0.5px 3px;
    border-radius: 2px;
  }
  pre.code {
    font-family: "Liberation Mono", "Courier New", monospace;
    font-size: 7.7pt;
    line-height: 1.38;
    background: #f1f5f9;
    border-left: 3px solid #4f81bd;
    padding: 8px 10px;
    margin: 7px 0 3px;
    white-space: pre-wrap;
    border-radius: 0 4px 4px 0;
  }

  /* Lists */
  ul.chev, ul.dot { margin: 4px 0 9px; padding-left: 22px; }
  ul.chev li, ul.dot li { margin-bottom: 4.5px; text-align: justify; }
  ul.chev { list-style: none; padding-left: 18px; }
  ul.chev li::before { content: "➢ "; font-size: 9pt; margin-left: -14px; margin-right: 4px; color: #1e293b; }

  /* Tables */
  table.tbl {
    width: 100%;
    border-collapse: collapse;
    margin: 8px 0 12px;
    font-size: 9.2pt;
    line-height: 1.34;
  }
  table.tbl.compact { font-size: 8.3pt; line-height: 1.28; }
  table.tbl th, table.tbl td {
    border: 0.9px solid #475569;
    padding: 5.5px 7px;
    text-align: left;
    vertical-align: top;
  }
  table.tbl.compact th, table.tbl.compact td { padding: 3.8px 5.5px; }
  table.tbl thead th { background: #dbe5f1; font-weight: 700; color: #0f172a; }
  td.pass { color: #047857; font-weight: 700; text-align: center !important; }

  /* Figures */
  figure.fig {
    margin: 10px auto 11px;
    text-align: center;
  }
  .fig-img {
    max-width: 100%;
    height: auto;
    border: 1px solid #cbd5e1;
    border-radius: 3px;
    display: block;
    margin: 0 auto;
    box-shadow: 0 1px 3px rgba(0,0,0,0.06);
  }
  .fig-svg-wrap {
    width: 100%;
    margin: 0 auto;
    display: flex;
    justify-content: center;
  }
  .fig-svg-wrap svg { max-height: 100%; width: 100%; height: auto; }
  figcaption {
    font-style: italic;
    font-size: 8.9pt;
    color: #334155;
    margin-top: 4px;
    text-align: center;
  }
  .two-col {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 10px;
    align-items: start;
  }
  .two-col figure.fig { margin: 6px 0; }
  .two-col figcaption { font-size: 8pt; }

  /* TOC & TOF */
  .toc-wrap { font-size: 10.6pt; line-height: 1.55; }
  .toc-l1, .toc-l2, .tof-line {
    display: flex;
    align-items: baseline;
    gap: 6px;
    margin-bottom: 3.5px;
  }
  .toc-l1 { font-weight: 700; margin-top: 8px; font-size: 11pt; }
  .toc-l2 { padding-left: 18px; font-size: 9.8pt; }
  .tof-wrap { font-size: 9pt; line-height: 1.44; }
  .tof-line { margin-bottom: 2.2px; }
  .dots {
    flex: 1;
    border-bottom: 1px dotted #94a3b8;
    min-width: 14px;
    margin-bottom: 3px;
  }
  .pg { font-variant-numeric: tabular-nums; font-weight: 600; color: #1e293b; }

  /* Tight helper for dense pages (pages 9, 12, 27) */
  .tight-p { font-size: 9.75pt; line-height: 1.36; }
  .tight-p .sub-h2 { font-size: 11.4pt; margin: 9px 0 4px; }
  .tight-p p { margin: 0 0 6px; }
  .tight-p ul.chev, .tight-p ul.dot { margin: 3px 0 6px; }
  .tight-p ul.chev li, .tight-p ul.dot li { margin-bottom: 3px; }
  .tight-p pre.code { font-size: 7.15pt; line-height: 1.28; padding: 6px 9px; margin: 5px 0 2px; }
  .tight-p p.code-cap { margin: 2px 0 6px; font-size: 8.2pt; }
  .tight-p table.tbl { margin: 5px 0 8px; }
</style>
</head>
<body>
${coverHtml}
${tocHtml1}
${tocHtml2}
${tofHtml}
${bodyPagesHtml}
</body>
</html>`;

fs.writeFileSync('.playwright-cli/report/netguard_report.html', finalHtml);
console.log(`BUILT HTML: ${totalPages} pages, ${figRows.length} figures, ${(finalHtml.length / 1024 / 1024).toFixed(2)} MB`);
