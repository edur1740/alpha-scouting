// Alpha Scouting server (Netlify Function). Many FRC teams, each in its own private team space.
import { getStore } from "@netlify/blobs";
import { createHash, createHmac, createPrivateKey, generateKeyPairSync, randomBytes, scryptSync, sign as cryptoSign, timingSafeEqual } from "node:crypto";
import { AsyncLocalStorage } from "node:async_hooks";
const SINGLE_TEAM = false;

/* ---------- team spaces ----------
   Each team (or group of teams, like The R.O.C.K.'s 144 and 325) has its own space: its own stores for
   notes, accounts, settings and alerts, and its own signing secret, so a login from one space can't
   even be read by another. Every request runs inside exactly one space (spaceCtx).
   The R.O.C.K.'s space ("rock") keeps the original store names, so its data never had to move. */
const LEGACY = "rock";
const SPACE_RE = /^[a-z0-9]{3,24}$/;
const spaceCtx = new AsyncLocalStorage        ();
const sp = () => spaceCtx.getStore() ?? LEGACY;
const named = (base        ) => (sp() === LEGACY ? base : `${base}--${sp()}`);
const notesStore = () => getStore({ name: named("scout-notes"), consistency: "strong" });
const usersStore = () => getStore({ name: named("scout-users"), consistency: "strong" });
const configStore = () => getStore({ name: named("scout-config"), consistency: "strong" });
const pushStore = () => getStore({ name: named("push-subs"), consistency: "strong" });
const limitStore = () => getStore({ name: "rate-limits", consistency: "strong" });
// Shared by all spaces: the list of spaces, and which team number / team code belongs to which space.
const spacesStore = () => getStore({ name: "scout-spaces", consistency: "strong" });

/* ---------- rate limiting: slow down password and team-code guessing ---------- */
const WINDOW_MS = 15 * 60 * 1000;
// Wrong tries allowed per 15 minutes. The tight per-account limit only applies to the
// network doing the guessing, so a prankster can't lock a real scout out of their account.
const LIMITS = { userNet: 5, user: 30, ip: 60, code: 5, newAccounts: 15 }; // ip is high because a whole team often shares one Wi-Fi
const limitKey = (kind        , id        ) => `${kind}-${createHash("sha256").update(`${sp()}|${id}`).digest("hex").slice(0, 32)}`;
const clientId = (req         , context         ) =>
  (context       )?.ip || req.headers.get("x-nf-client-connection-ip") || req.headers.get("x-forwarded-for")?.split(",")[0].trim() || "unknown";
// Each try is its own blob (<key>/<time>-<random>) and is written BEFORE the check, so tries sent
// at the same moment all count each other. (Read-then-add let a burst of parallel guesses slip past.)
                            
async function tryOnce(key        , max        )                                    {
  const s = limitStore();
  const blob = `${key}/${Date.now()}-${randomBytes(4).toString("hex")}`;
  await s.set(blob, "1");
  const now = Date.now();
  const times           = [];
  for (const { key: k } of (await s.list({ prefix: key + "/" })).blobs) {
    const ts = parseInt(k.slice(key.length + 1));
    if (now - ts < WINDOW_MS) times.push(ts);
    else s.delete(k).catch(() => {}); // older than the window: tidy up
  }
  if (times.length <= max) return { wait: 0, t: { blob } };
  await s.delete(blob); // a blocked try doesn't count against anyone
  return { wait: Math.max(1, Math.ceil((Math.min(...times) + WINDOW_MS - now) / 60000)), t: { blob } };
}
const forget = (t     ) => limitStore().delete(t.blob);
async function clearTries(key        ) {
  const s = limitStore();
  for (const { key: k } of (await s.list({ prefix: key + "/" })).blobs) await s.delete(k);
}
const tooMany = (mins        ) =>
  json({ error: `Too many wrong tries. Wait ${mins} minute${mins === 1 ? "" : "s"} and try again.` }, 429);

const json = (body         , status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
    },
  });

const clip = (v         , n        ) => String(v ?? "").slice(0, n);
// A request body that isn't a JSON object (null, a number, an array) is treated as empty.
const obj = (v     )      => (v && typeof v === "object" && !Array.isArray(v) ? v : {});
const readBody = async (req         ) => obj(await req.json().catch(() => null));
// Read, change and write one blob without losing someone else's write made in between:
// the write only lands if the blob hasn't changed since it was read, otherwise it tries again.
// Every password reset is logged so the team's owner always knows about it.
async function logReset(by, user, name, kind) {
  await updateJSON(configStore(), "resets", (cur) => ({
    list: [{ by, user, name: String(name || user).slice(0, 20), kind, at: new Date().toISOString() }, ...(Array.isArray(cur?.list) ? cur.list : [])].slice(0, 30),
  })).catch((e) => console.error(e));
}
// The site owner hears when a team asks for a space or an account is made on another team (team name only, no usernames).
async function logSite(kind, team) {
  if (SINGLE_TEAM) return;
  await spaceCtx.run(LEGACY, () => updateJSON(configStore(), "site-log", (cur) => ({
    list: [{ kind, team: String(team || "a team").slice(0, 40), at: new Date().toISOString() }, ...(Array.isArray(cur?.list) ? cur.list : [])].slice(0, 50),
  }))).catch((e) => console.error(e));
}
async function recentSite() {
  const r = await spaceCtx.run(LEGACY, () => configStore().get("site-log", { type: "json" }));
  return Array.isArray(r?.list) ? r.list.slice(0, 30) : [];
}
async function logAccountMade() {
  if (sp() === LEGACY) return; // the owner already sees their own team's joins
  await logSite("account", (await getSpace(sp()))?.name);
}
async function recentResets() {
  const r = await configStore().get("resets", { type: "json" });
  return Array.isArray(r?.list) ? r.list.slice(0, 15) : [];
}
async function updateJSON(store     , key        , fn                   ) {
  for (let i = 0; i < 8; i++) {
    const got      = await store.getWithMetadata(key, { type: "json" });
    const next = fn(got?.data ?? null);
    const r      = await store.setJSON(key, next, got ? { onlyIfMatch: got.etag } : { onlyIfNew: true });
    if (r?.modified !== false) return next;
    await new Promise((res) => setTimeout(res, 15 + Math.random() * 60));
  }
  throw new Error("Too many changes at once");
}
const ID_RE = /^[a-z0-9]{6,40}$/;
const USER_RE = /^[a-z0-9_]{3,20}$/;
const TOKEN_DAYS = 180;

                
               
               
               
                  
                  
                     
                                                                         
                                                                               
                                                    
                    
                     
  

// Usernames listed in the ADMINS environment variable are always admins.
// (Only for The R.O.C.K.'s space. Other spaces get their owner when they're approved.)
const envAdmins = () =>
  (sp() !== LEGACY ? "" : Netlify.env.get("ADMINS") ?? "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
// The owner is stored in the app so it can be handed to someone else.
// Until it's set, the first name in ADMINS is the owner.
async function getOwner()                  {
  const v      = await configStore().get("owner", { type: "json" });
  if (v?.user && (await usersStore().get(v.user))) return v.user;
  return envAdmins()[0] ?? "";
}
const isAdmin = (user        , rec                , owner        ) =>
  !!rec && (rec.admin === true || envAdmins().includes(user) || user === owner);

                                                                                                                       
async function getSettings()                    {
  const v      = await configStore().get("settings", { type: "json" });
  return { signupsOpen: v?.signupsOpen !== false, scheduleOn: v?.scheduleOn === true, pickView: v?.pickView === true || v?.pickMove === true, pickVote: v?.pickVote === true, pickMove: v?.pickMove === true };
}
async function saveSettings(patch                   ) {
  await configStore().setJSON("settings", { ...(await getSettings()), ...patch });
}
const signupsOpen = async () => (await getSettings()).signupsOpen;

/* ---------- spaces: records, team numbers, team codes ---------- */
                                                                      
              
                                              
                                                            
                                    
                                                         
                                                                                                     
                                                                                   
  
const COLOR_RE = /^#[0-9a-f]{6}$/;
const LEGACY_SPACE        = {
  id: LEGACY, name: "R.O.C.K.", status: "approved", created: "2026-11-24T00:00:00.000Z", contact: { name: "", email: "", note: "" }, site: "https://rock144.com",
  teams: [
    { num: "144", name: "Operation Orange", bg: "#ff6a13", fg: "#ffffff" },
    { num: "325", name: "Respawn Robotics", bg: "#1e6fe8", fg: "#ffffff" },
  ],
};
async function getSpace(id        )                        {
  if (!SPACE_RE.test(id)) return null;
  const v = (await spacesStore().get(`space-${id}`, { type: "json" }))                ;
  if (SINGLE_TEAM) {
    if (id !== LEGACY) return null; // R.O.C.K. Scout Notes: other teams' spaces don't exist here
    const base = v ?? LEGACY_SPACE, keep = (base.teams || []).filter((t) => ["144", "325"].includes(t.num));
    return { ...base, status: "approved", teams: keep.length ? keep : ROCK_ONLY };
  }
  if (v && id === LEGACY && v.site === undefined) return { ...v, site: LEGACY_SPACE.site }; // R.O.C.K.'s website unless the owner changes it
  return v ?? (id === LEGACY ? LEGACY_SPACE : null);
}
function cleanTeams(v         )             {
  const seen = new Set        ();
  return (Array.isArray(v) ? v : []).slice(0, 6).map((t0) => {
    const t = obj(t0);
    const color = (c         , d        ) => (COLOR_RE.test(clip(c, 7).toLowerCase()) ? clip(c, 7).toLowerCase() : d);
    return { num: okNum(clip(t.num, 6)), name: clip(t.name, 40).trim(), bg: color(t.bg, "#888888"), fg: color(t.fg, "#ffffff") };
  }).filter((t) => t.num && !seen.has(t.num) && seen.add(t.num));
}
const okNum = (s        ) => { s = String(s || "").replace(/\D/g, "").replace(/^0+/, ""); return s && +s <= 25000 ? s : ""; };
const publicSpace = (x       ) => ({ id: x.id, name: x.name, teams: x.teams, site: x.site || "" });
// The only teams in R.O.C.K. Scout Notes.
const ROCK_ONLY = [{ num: "144", name: "Operation Orange", bg: "#ff6a13", fg: "#ffffff" }, { num: "325", name: "Respawn Robotics", bg: "#1e6fe8", fg: "#ffffff" }];
// A team's website: an http(s) address with a real host name. "" for none; null if it doesn't look right.
function cleanSite(v) {
  let t = clip(v, 200).trim();
  if (!t) return "";
  if (!/^https?:\/\//i.test(t)) t = "https://" + t;
  try {
    const u = new URL(t);
    if (!/^https?:$/.test(u.protocol) || !/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(u.hostname) || u.username || u.password) return null;
    return u.href.replace(/\/$/, "");
  } catch (e) { return null; }
}
// The R.O.C.K.'s numbers point at its space until its owner first saves team settings
// (after that, its saved record decides, so it can give a number up).
async function ensureLegacyIndex() {
  if (await spacesStore().get(`space-${LEGACY}`)) return;
  for (const t of LEGACY_SPACE.teams) await spacesStore().set(`num-${t.num}`, LEGACY, { onlyIfNew: true });
}
// Change one space record in a single step, so a status change (like turning a space off) and a
// settings save at the same moment can't undo each other. fn returns the new record, or a message to refuse.
async function updateSpace(id        , fn                                )                          {
  let refused                = null;
  const next = await updateJSON(spacesStore(), `space-${id}`, (cur) => {
    const base        = cur ?? LEGACY_SPACE; // callers check the space exists first; only "rock" can be missing
    const r = fn(base);
    if (typeof r === "string") { refused = r; return base; }
    return r;
  });
  return refused ?? next;
}
// Remove any team-number links that point at this space but aren't in its team list anymore.
async function syncNums(id        , keep          ) {
  const s = spacesStore();
  for (const { key } of (await s.list({ prefix: "num-" })).blobs)
    if (!keep.includes(key.slice(4)) && (await s.get(key)) === id) await s.delete(key);
}
const WAIT_DAYS = 14; // requests nobody answered expire, so they can't hold team numbers forever
const livePending = (x       ) => x.status === "pending" && Date.now() - Date.parse(x.created) < WAIT_DAYS * 864e5;
const newTv = () => 1 + Math.floor(Math.random() * 1e6); // a reused username never revives an old login
async function spaceForNum(num        )                         {
  const n = clip(num, 6).replace(/\D/g, "").replace(/^0+/, "");
  if (!n) return null;
  await ensureLegacyIndex();
  return ((await spacesStore().get(`num-${n}`))                 ) || null;
}
// Team codes: each space has its own. The code itself is kept in that space's settings (so its leads
// can see it); a lookup from a scrambled form of the code to the space lives in the shared store.
const codeHash = (c        ) => createHash("sha256").update(c.trim()).digest("hex").slice(0, 40);
const newCode = () => {
  const a = "abcdefghjkmnpqrstuvwxyz23456789";
  const b = randomBytes(9);
  return Array.from(b, (x) => a[x % a.length]).join("").replace(/(.{3})(.{3})(.{3})/, "$1-$2-$3");
};
async function teamCode()                  {
  const v      = await configStore().get("team-code", { type: "json" });
  if (v?.code) return v.code;
  return sp() === LEGACY ? Netlify.env.get("TEAM_CODE") ?? "" : "";
}
async function setTeamCode(code        ) {
  const old = await teamCode();
  await spacesStore().set(`code-${codeHash(code)}`, sp());
  await configStore().setJSON("team-code", { code, set: new Date().toISOString() });
  if (old && old !== code) await spacesStore().delete(`code-${codeHash(old)}`);
}
async function spaceForCode(code        )                         {
  const c = clip(code, 100).trim();
  if (!c) return null;
  const hit = (await spacesStore().get(`code-${codeHash(c)}`)) || (await spacesStore().get(`code-${codeHash(c.toLowerCase())}`));
  if (hit) return hit;
  // The R.O.C.K.'s original code from Netlify, until its owner makes a new one in the app.
  const legacy = await spaceCtx.run(LEGACY, async () => ((await configStore().get("team-code")) ? "" : Netlify.env.get("TEAM_CODE") ?? ""));
  return legacy && c.toLowerCase() === legacy.toLowerCase() ? LEGACY : null;
}
async function allSpaces()                   {
  const s = spacesStore();
  const out          = [];
  for (const { key } of (await s.list({ prefix: "space-" })).blobs) {
    const v = (await s.get(key, { type: "json" }))                ;
    if (v) out.push(v);
  }
  if (!out.some((x) => x.id === LEGACY)) out.unshift(LEGACY_SPACE);
  return out;
}
// Names and bumper colors of every approved team: the only thing spaces can see of each other.
async function directory() {
  const teams                                                = [];
  if (SINGLE_TEAM) return ROCK_ONLY.map((t) => ({ ...t, space: "The R.O.C.K.", sid: LEGACY }));
  for (const x of await allSpaces()) if (x.status === "approved") for (const t of x.teams) teams.push({ ...t, space: x.name, sid: x.id });
  return teams;
}
async function spaceList() {
  const all = (await allSpaces()).filter((x) => x.status === "approved");
  if (!all.some((x) => x.id === LEGACY)) all.unshift(await getSpace(LEGACY));
  return all.filter(Boolean).sort((a, b) => (b.id === LEGACY) - (a.id === LEGACY) || a.name.localeCompare(b.name)).map((x) => ({ name: x.name, site: x.site || "", teams: x.teams }));
}

/* ---------- scouting schedule ---------- */
const SLOTS = ["R1", "R2", "R3", "B1", "B2", "B3"];
                                                                                                                                               

const EV_RE = /^[a-z0-9]{4,40}$/;
const goodId = (v         ) => typeof v === "string" && EV_RE.test(v) && v !== "undefined" && v !== "null";
const schedKey = (ev        ) => `schedule-${goodId(ev) ? ev : "none"}`;
async function getSchedule(ev        )                   {
  const v      = await configStore().get(schedKey(ev), { type: "json" });
  return Array.isArray(v?.blocks) ? v.blocks : [];
}

/* ---------- events ---------- */
                                                                                                                    
// The Blue Alliance event code, e.g. 2026ohcl (year + event).
const TBA_RE = /^\d{4}[a-z][a-z0-9]{1,15}$/;
async function getEvents()                                                    {
  const v      = await configStore().get("events", { type: "json" });
  return { events: Array.isArray(v?.events) ? v.events : [], current: v?.current ?? null };
}
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
function cleanEvents(input         )       {
  if (!Array.isArray(input)) return [];
  return input.slice(0, 100).map((e     ) => ({
    id: goodId(e?.id) ? e.id : randomBytes(6).toString("hex"),
    name: clip(e?.name, 80).trim(),
    start: DATE_RE.test(e?.start) ? e.start : "",
    end: DATE_RE.test(e?.end) ? e.end : "",
    location: clip(e?.location, 80).trim(),
    teams: [...new Set((Array.isArray(e?.teams) ? e.teams : []).slice(0, 120).map((t         ) => okNum(clip(t, 6))).filter(Boolean))]            ,
    tba: TBA_RE.test(clip(e?.tba, 24).trim().toLowerCase()) ? clip(e?.tba, 24).trim().toLowerCase() : "",
    sched: !!e?.sched,
  })).filter((e) => e.name);
}

/* ---------- match schedule from The Blue Alliance ----------
   Needs a free TBA read key in the TBA_KEY environment variable.
   Each event's matches are kept in Blobs and fetched again at most every few minutes,
   so a whole team of phones only causes one request to TBA. */
                                                                                                                     
                                                                                                           
const matchKey = (ev        ) => `matches-${goodId(ev) ? ev : "none"}`;
const FRESH_MS = 3 * 60 * 1000;
const teamNum = (k         ) => clip(k, 12).replace(/\D/g, "").slice(0, 6);
async function readMatches(ev        )                             {
  return (await configStore().get(matchKey(ev), { type: "json" }))                     ;
}
async function tba(path) {
  const key = Netlify.env.get("TBA_KEY");
  if (!key) throw Object.assign(new Error("no key"), { nokey: true });
  const r = await fetch("https://www.thebluealliance.com/api/v3" + path, { headers: { "X-TBA-Auth-Key": key }, signal: AbortSignal.timeout(8000) });
  if (r.status === 404) return null;
  if (!r.ok) throw new Error("TBA " + r.status);
  return r.json();
}
async function getMatches(ev, force = false) {
  const e = (await getEvents()).events.find((x) => x.id === ev);
  if (e && e.tba) return await tbaMatches(e, force);
  const m = await readMatches(ev);
  if (!e || !e.sched || !m || m.tba) return { tba: "", fetched: null, matches: [], error: "" };
  return { tba: "manual", fetched: m.fetched || null, matches: Array.isArray(m.matches) ? m.matches : [], error: "" };
}
async function tbaMatches(e, force) {
  const ev = e.id;
  const cached = await readMatches(ev);
  const have = cached && cached.tba === e.tba ? cached : null;
  const age = have?.fetched ? Date.now() - Date.parse(have.fetched) : Infinity;
  if (have && age < (force ? 20_000 : FRESH_MS)) return have; // a refresh tap still waits 20 seconds between real fetches
  // After a failed fetch, wait a minute before asking TBA again, so phones don't each wait on a site that's down.
  if (have?.tried && Date.now() - Date.parse(have.tried) < 60_000) return have;
  try {
    const [raw, keys] = await Promise.all([tba(`/event/${e.tba}/matches/simple`), tba(`/event/${e.tba}/teams/keys`)]);
    if (raw === null) {
      const out = { tba: e.tba, fetched: have?.fetched ?? null, matches: have?.matches ?? [], error: "The Blue Alliance doesn't know that event code. Check it on the event's Edit page.", tried: new Date().toISOString() };
      await configStore().setJSON(matchKey(ev), out);
      return out;
    }
    if (!Array.isArray(raw)) throw new Error("TBA sent something that isn't a match list");
    const matches = raw
      .filter((m) => m?.comp_level === "qm" && Number(m.match_number) > 0)
      .map((m) => {
        m = obj(m);
        const side = (c) => (Array.isArray(m.alliances?.[c]?.team_keys) ? m.alliances[c].team_keys : []).slice(0, 3).map(teamNum);
        const score = (c) => (typeof m.alliances?.[c]?.score === "number" && m.alliances[c].score >= 0 ? m.alliances[c].score : null);
        const t = m.actual_time ?? m.predicted_time ?? m.time;
        return { n: Math.min(999, Number(m.match_number)), red: side("red"), blue: side("blue"), time: typeof t === "number" ? t : null, rs: score("red"), bs: score("blue") };
      })
      .sort((a, b) => a.n - b.n)
      .slice(0, 400);
    const out = { tba: e.tba, fetched: new Date().toISOString(), matches, error: "" };
    await configStore().setJSON(matchKey(ev), out);
    // Add any teams TBA lists to the event, so the Teams and Picklist pages are complete.
    const found = new Set(e.teams);
    (Array.isArray(keys) ? keys : []).forEach((k) => okNum(teamNum(k)) && found.add(okNum(teamNum(k))));
    matches.forEach((m) => [...m.red, ...m.blue].forEach((t) => okNum(t) && found.add(okNum(t))));
    if (found.size > e.teams.length) {
      await updateJSON(configStore(), "events", (cur) => ({
        events: (Array.isArray(cur?.events) ? cur.events : []).map((x) => (x.id === ev ? { ...x, teams: [...new Set([...x.teams, ...found])].slice(0, 120) } : x)),
        current: cur?.current ?? null,
      }));
    }
    return out;
  } catch (err) {
    if (!err?.nokey) console.error("TBA fetch failed", err);
    const out = {
      tba: e.tba, fetched: have?.fetched ?? null, matches: have?.matches ?? [],
      error: err?.nokey ? "Match schedules from The Blue Alliance aren't set up on this site yet. Paste the match list instead." : "Couldn't reach The Blue Alliance. Showing the last copy we have.",
    };
    if (!err?.nokey) { out.tried = new Date().toISOString(); await configStore().setJSON(matchKey(ev), out).catch(() => {}); }
    return out;
  }
}
// One match per line: match number, Red 1-3, Blue 1-3, then optional Red and Blue scores.
function parseMatches(text) {
  const out = new Map(), skipped = [];
  String(text || "").split(/\r?\n/).slice(0, 600).forEach((raw, i) => {
    if (!raw.trim()) return;
    const nums = raw.replace(/\b\d{1,2}:\d{2}\b/g, " ").match(/\d+/g) || [];
    const n = +nums[0];
    if (nums.length < 7 || !(n >= 1 && n <= 999)) { skipped.push(i + 1); return; }
    const tail = raw.slice(raw.search(/\d/)).replace(/\b\d{1,2}:\d{2}\s*(am|pm)?\b/gi, " ").replace(/\b(vs|v)\b\.?/gi, " ");
    if (/[a-z]/i.test(tail)) { skipped.push(i + 1); return; } // words mixed into the numbers
    const t = nums.slice(1, 7).map((x) => okNum(x.slice(0, 6)));
    if (t.some((x) => !x)) { skipped.push(i + 1); return; }
    if (new Set(t).size < 6) { skipped.push(i + 1); return; } // the same team twice in one match
    const rs = nums.length >= 9 ? +nums[7] : null, bs = nums.length >= 9 ? +nums[8] : null;
    out.set(n, { n, red: t.slice(0, 3), blue: t.slice(3, 6), time: null, rs, bs });
  });
  const matches = [...out.values()].sort((a, b) => a.n - b.n).slice(0, 400);
  matches.skipped = skipped;
  return matches;
}
async function saveMatches(req, admin) {
  if (!admin) return json({ error: "Only admins can change the match list" }, 403);
  const ev = new URL(req.url).searchParams.get("event") || "";
  const evs = await getEvents(); const e = evs.events.find((x) => x.id === ev);
  if (!e) return json({ error: "That event doesn't exist" }, 404);
  const body = await readBody(req);
  const matches = parseMatches(body.text);
  if (String(body.text || "").trim() && !matches.length) return json({ error: "Couldn't read any matches. Put one match per line: the match number, then the six team numbers (Red 1, 2, 3, then Blue 1, 2, 3)." }, 400);
  if (matches.length) await configStore().setJSON(matchKey(ev), { fetched: new Date().toISOString(), matches });
  else await configStore().delete(matchKey(ev));
  const found = new Set(e.teams); matches.forEach((m) => [...m.red, ...m.blue].forEach((t) => t && found.add(t)));
  await updateJSON(configStore(), "events", (cur) => ({ events: (Array.isArray(cur?.events) ? cur.events : []).map((x) => (x.id === ev ? { ...x, sched: matches.length > 0, teams: [...new Set([...x.teams, ...found])].slice(0, 120) } : x)), current: cur?.current ?? null }));
  return json({ ok: true, count: matches.length, skipped: matches.skipped || [], ...(await getMatches(ev)) });
}

/* ---------- picklist (one per event) ----------
   Admins rank teams. Switches let scouts see the list, vote on teams, and move teams on the list
   (moving turns seeing on). A move is applied to the list as it is now, so two people moving
   different teams at once don't undo each other.
   Each scout's votes are their own blob, so two scouts voting at once never overwrite each other. */
const pickKey = (ev        ) => `picklist-${goodId(ev) ? ev : "none"}`;
const voteKey = (ev        , user        ) => `votes-${goodId(ev) ? ev : "none"}-${user}`;
const cleanOrder = (v         ) =>
  [...new Set((Array.isArray(v) ? v : []).slice(0, 150).map((t) => okNum(clip(t, 6))).filter(Boolean))]            ;
const cleanVotes = (v     ) => {
  const out                         = {};
  for (const [t, x] of Object.entries(v && typeof v === "object" ? v : {}).slice(0, 400)) {
    const team = clip(t, 6).replace(/\D/g, "");
    if (team && (x === 1 || x === -1)) out[team] = x;
  }
  return out;
};
async function allVotes(ev        ) {
  const s = configStore();
  const pre = `votes-${ev}-`;
  const { blobs } = await s.list({ prefix: pre });
  const out                                         = {};
  await Promise.all(blobs.filter(({ key }) => key.startsWith(pre)).map(async ({ key }) => {
    const u = key.slice(pre.length);
    if (USER_RE.test(u)) out[u] = cleanVotes(await s.get(key, { type: "json" }));
  }));
  return out;
}
// When an account is deleted: its votes go, it comes off every schedule, and notes it leaves behind
// keep the scout's name but no longer belong to the username (so a new account with that name can't delete them).
async function forgetUser(user        ) {
  await deleteVotesOf(user);
  const { events } = await getEvents();
  for (const ev of [...events.map((e) => e.id), "none"]) {
    if (!(await getSchedule(ev)).length) continue;
    await updateJSON(configStore(), schedKey(ev), (cur) => {
      const blocks = (Array.isArray(cur?.blocks) ? cur.blocks : []).map((b       ) => ({
        ...b,
        slots: Object.fromEntries(Object.entries(b.slots || {}).filter(([, u]) => u !== user)),
        watches: (b.watches || []).filter((w) => w.scout !== user),
      })).filter((b       ) => Object.keys(b.slots).length || b.watches.length || b.note);
      return { ...(cur || {}), blocks };
    });
  }
  const ns = notesStore();
  for (const n of await allNotes()) if (n.author === user) { const { id, ...rest } = n; await ns.setJSON(id, { ...rest, author: "" }); }
}
async function deleteVotesOf(user        ) {
  const s = configStore();
  const { blobs } = await s.list({ prefix: "votes-" });
  for (const { key } of blobs) if (key.startsWith("votes-") && key.endsWith(`-${user}`) && key.slice(6).split("-").slice(1).join("-") === user) await s.delete(key);
}
async function userNames() {
  const s = usersStore();
  const names                         = {};
  await Promise.all((await s.list()).blobs.map(async ({ key }) => {
    const r = (await s.get(key, { type: "json" }))                  ;
    if (r) names[key] = r.name || key;
  }));
  return names;
}
async function picklist(req         , user        , admin         ) {
  const ev = new URL(req.url).searchParams.get("event") || "";
  if (!goodId(ev)) return json({ error: "Pick an event" }, 400);
  if (!(await getEvents()).events.some((e) => e.id === ev)) return json({ error: "That event doesn't exist" }, 404);
  const { pickView, pickVote, pickMove } = await getSettings();
  const cfg = configStore();
  if (req.method === "GET") {
    const mine = cleanVotes(await cfg.get(voteKey(ev, user), { type: "json" }));
    if (!admin && !pickView) return json({ view: false, vote: pickVote, move: false, order: [], mine });
    const pl      = await cfg.get(pickKey(ev), { type: "json" });
    const out      = { view: pickView, vote: pickVote, move: pickMove, order: cleanOrder(pl?.order), updated: pl?.updated ?? null, mine };
    if (admin) {
      // Who voted which way on each team, for admins only.
      const votes = await allVotes(ev), names = await userNames();
      const tally                                                   = {};
      for (const [u, vs] of Object.entries(votes))
        for (const [t, v] of Object.entries(vs)) {
          const row = tally[t] || (tally[t] = { up: [], down: [] });
          (v === 1 ? row.up : row.down).push(names[u] || u);
        }
      out.tally = tally;
    }
    return json(out);
  }
  const body      = await readBody(req);
  if (body.action === "vote") {
    if (!pickVote && !admin) return json({ error: "Voting is turned off right now" }, 403);
    const team = clip(body.team, 6).replace(/\D/g, "");
    if (!team) return json({ error: "Which team?" }, 400);
    const mine = await updateJSON(cfg, voteKey(ev, user), (cur) => {
      const m = cleanVotes(cur);
      if (body.v === 1 || body.v === -1) m[team] = body.v;
      else delete m[team];
      return m;
    });
    return json({ ok: true, mine });
  }
  if (body.action === "move") {
    // to = new position (0 = top). Scouts with the move switch can only reorder teams already on the list;
    // adding (a team not on it) or taking off (to = -1) is for admins.
    if (!admin && !pickMove) return json({ error: "Only admins can change the picklist" }, 403);
    const team = clip(body.team, 6).replace(/\D/g, "");
    const to = Number.isInteger(body.to) ? body.to : NaN;
    if (!team || !(to >= -1 && to < 150)) return json({ error: "Bad move" }, 400);
    let refused = false;
    const next = await updateJSON(cfg, pickKey(ev), (cur) => {
      const order = cleanOrder(cur?.order);
      const at = order.indexOf(team);
      refused = !admin && (at < 0 || to < 0);
      if (refused) return cur ?? { order: [] };
      if (at >= 0) order.splice(at, 1);
      if (to >= 0) order.splice(Math.min(to, order.length), 0, team);
      return { order: order.slice(0, 150), updated: new Date().toISOString(), by: user };
    });
    if (refused) return json({ error: "Only admins can add or take teams off the list" }, 403);
    return json({ ok: true, order: cleanOrder(next.order) });
  }
  if (!admin) return json({ error: "Only admins can change the picklist" }, 403);
  if (body.action === "order") {
    const order = cleanOrder(body.order);
    await cfg.setJSON(pickKey(ev), { order, updated: new Date().toISOString(), by: user });
    return json({ ok: true, order });
  }
  if (body.action === "settings") {
    const patch                    = {};
    if (typeof body.view === "boolean") patch.pickView = body.view;
    if (typeof body.vote === "boolean") patch.pickVote = body.vote;
    if (typeof body.move === "boolean") patch.pickMove = body.move;
    if (patch.pickMove === true && body.view !== false) patch.pickView = true; // moving needs seeing
    if (patch.pickView === false) patch.pickMove = false; // "hide it" wins over "let them move it"
    await saveSettings(patch);
    const s = await getSettings();
    return json({ ok: true, view: s.pickView, vote: s.pickVote, move: s.pickMove });
  }
  return json({ error: "Unknown action" }, 400);
}

function cleanBlocks(input         )          {
  if (!Array.isArray(input)) return [];
  return input.slice(0, 400).map((b0     ) => {
    const b = obj(b0);
    const from = Math.max(0, Math.min(999, parseInt(b?.from) || 0));
    const to = Math.max(from, Math.min(999, parseInt(b?.to) || from));
    const slots                         = {};
    for (const s of SLOTS) {
      const u = clip(b?.slots?.[s], 20).toLowerCase();
      if (USER_RE.test(u)) slots[s] = u;
    }
    const watches = (Array.isArray(b?.watches) ? b.watches : []).slice(0, 12)
      .map((w     ) => ({ team: clip(w?.team, 6).replace(/\D/g, ""), scout: clip(w?.scout, 20).toLowerCase() }))
      .filter((w     ) => w.team && USER_RE.test(w.scout));
    const id = goodId(b?.id) ? b.id : randomBytes(6).toString("hex");
    return { id, from, to, slots, watches, note: clip(b?.note, 200) };
  }).filter((b) => b.from > 0).sort((a, b) => a.from - b.from);
}
// Apply per-spot changes ({n: match, k: "R1".."B3", u: username or "" to clear}) to the stored blocks.
// A change inside an old range block splits it, so the rest of the range keeps its scouts.
function applyChanges(blocks         , changes         )          {
  let out          = blocks.map((b) => ({ ...b, slots: { ...b.slots }, watches: [...(b.watches || [])] }));
  for (const c of (Array.isArray(changes) ? changes : []).slice(0, 800)) {
    const n = Number(obj(c).n), k = clip(obj(c).k, 2), u = clip(obj(c).u, 20).toLowerCase();
    if (!Number.isInteger(n) || n < 1 || n > 999 || !SLOTS.includes(k) || (u && !USER_RE.test(u))) continue;
    const i = out.findIndex((b) => b.from <= n && n <= b.to);
    if (i < 0) {
      if (u) out.push({ id: "match" + n, from: n, to: n, slots: { [k]: u }, watches: [], note: "" });
      continue;
    }
    const b = out[i];
    if (b.from !== b.to) {
      const piece = (from        , to        , id        ) => ({ ...b, id, from, to, slots: { ...b.slots }, watches: [...b.watches] });
      const parts = [];
      if (n > b.from) parts.push(piece(b.from, n - 1, b.id));
      parts.push(piece(n, n, "match" + n));
      if (n < b.to) parts.push(piece(n + 1, b.to, randomBytes(6).toString("hex")));
      out.splice(i, 1, ...parts);
    }
    const one = out.find((x) => x.from === n && x.to === n) ;
    if (u) one.slots[k] = u;
    else delete one.slots[k];
  }
  out = out.filter((b) => Object.keys(b.slots).length || b.watches.length || b.note);
  return cleanBlocks(out);
}
async function scheduleView(admin         , ev        ) {
  const { scheduleOn } = await getSettings();
  if (!scheduleOn && !admin) return json({ on: false, blocks: [], names: {} });
  const blocks = await getSchedule(ev);
  const s = usersStore();
  const { blobs } = await s.list();
  const names                         = {};
  await Promise.all(blobs.map(async ({ key }) => {
    const r = (await s.get(key, { type: "json" }))                  ;
    if (r && !r.disabled) names[key] = r.name || key;
  }));
  return json({ on: scheduleOn, event: ev, blocks, names });
}

// Signing secret is created once and kept in Blobs, so no extra setup is needed.
async function secret()                  {
  const s = configStore();
  const existing = await s.get("signing-secret");
  if (existing) return existing;
  await s.set("signing-secret", randomBytes(32).toString("hex"), { onlyIfNew: true });
  return (await s.get("signing-secret"))          ;
}

const sign = (data        , key        ) => createHmac("sha256", key).update(data).digest("base64url");
const getUser = async (user        ) => (await usersStore().get(user, { type: "json" }))                  ;
const putUser = (user        , rec         ) => usersStore().setJSON(user, rec);

// R.O.C.K. tokens keep their original form (user.tv.exp.sig), so nobody there gets signed out.
// Other spaces' tokens start with the space id and are signed with that space's own secret.
async function makeToken(user        , tv        ) {
  const exp = Date.now() + TOKEN_DAYS * 864e5;
  const data = sp() === LEGACY ? `${user}.${tv}.${exp}` : `${sp()}.${user}.${tv}.${exp}`;
  return `${data}.${sign(data, await secret())}`;
}
const tokenParts = (req         ) => {
  const h = req.headers.get("authorization") ?? "";
  return (h.startsWith("Bearer ") ? h.slice(7) : "").split(".");
};
// Which space a request's token says it's for (checked properly by readToken inside that space).
const tokenSpace = (req         ) => {
  const p = tokenParts(req);
  if (SINGLE_TEAM) return LEGACY; // other teams' logins never work here
  return p.length === 5 && SPACE_RE.test(p[0]) ? p[0] : LEGACY;
};

async function readToken(req         )                                                 {
  const parts = tokenParts(req);
  if (parts.length !== (sp() === LEGACY ? 4 : 5)) return null;
  if (parts.length === 5 && parts.shift() !== sp()) return null;
  const [user, tv, exp, sig] = parts;
  if (!USER_RE.test(user) || !(Number(exp) > Date.now())) return null;
  const good = sign(sp() === LEGACY ? `${user}.${tv}.${exp}` : `${sp()}.${user}.${tv}.${exp}`, await secret());
  const a = Buffer.from(sig), b = Buffer.from(good);
  if (a.length !== b.length || !timingSafeEqual(a, b)) return null;
  const rec = await getUser(user);
  if (!rec || rec.disabled || String(rec.tv ?? 0) !== tv) return null;
  return { user, rec };
}

// Passwords: PBKDF2 from the browser's own crypto. Accounts restored from a backup of the online app
// use scrypt; that check loads only when needed.
const pwEnc = new TextEncoder();
const hexOf = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
async function pbkdf2(pw, salt) {
  const k = await crypto.subtle.importKey("raw", pwEnc.encode(pw), "PBKDF2", false, ["deriveBits"]);
  return hexOf(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: pwEnc.encode(salt), iterations: 150000 }, k, 256));
}
async function scryptHex(pw, salt) {
  return scryptSync(pw, salt, 32).toString("hex");
}
const hashPw = (pw, rec) => (rec.algo === "p2" ? pbkdf2(pw, rec.salt) : scryptHex(pw, rec.salt));
const pwOk = async (pw, rec) => {
  try {
    const a = Buffer.from(await hashPw(pw, rec), "hex"), b = Buffer.from(String(rec.hash || ""), "hex");
    return a.length > 0 && a.length === b.length && timingSafeEqual(a, b);
  } catch (e) { return false; }
};
const setPw = async (rec, pw) => {
  rec.salt = randomBytes(16).toString("hex");
  delete rec.algo;
  rec.hash = await scryptHex(pw, rec.salt);
};

/* ---------- phone alerts (Web Push, no payload) ---------- */
// VAPID keys are made once and kept in Blobs, so no setup is needed.
async function getVapid()                                     {
  const s = configStore();
  let v      = await s.get("vapid", { type: "json" });
  if (!v) {
    const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const pj      = publicKey.export({ format: "jwk" });
    const pub = Buffer.concat([Buffer.from([4]), Buffer.from(pj.x, "base64url"), Buffer.from(pj.y, "base64url")]).toString("base64url");
    await s.setJSON("vapid", { pub, jwk: privateKey.export({ format: "jwk" }) }, { onlyIfNew: true });
    v = await s.get("vapid", { type: "json" });
  }
  return v;
}
async function sendPush(endpoint        )                  {
  const { pub, jwk } = await getVapid();
  const enc = (o         ) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const unsigned = `${enc({ typ: "JWT", alg: "ES256" })}.${enc({ aud: new URL(endpoint).origin, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: "https://rock-scout-notes.netlify.app" })}`;
  const sig = cryptoSign("sha256", Buffer.from(unsigned), { key: createPrivateKey({ key: jwk, format: "jwk" }), dsaEncoding: "ieee-p1363" }).toString("base64url");
  const r = await fetch(endpoint, {
    method: "POST",
    headers: { TTL: "86400", Urgency: "high", Authorization: `vapid t=${unsigned}.${sig}, k=${pub}`, "Content-Length": "0" },
  });
  return r.status;
}
const subKey = (endpoint        ) => createHash("sha256").update(endpoint).digest("hex").slice(0, 40);
async function pushTo(filter                                    ) {
  const s = pushStore();
  const { blobs } = await s.list();
  let sent = 0;
  await Promise.all(blobs.map(async ({ key }) => {
    const sub      = await s.get(key, { type: "json" });
    if (!sub?.endpoint || !(await filter(sub.user))) return;
    try {
      const st = await sendPush(sub.endpoint);
      if (st === 404 || st === 410) await s.delete(key); // phone unsubscribed
      else if (st < 300) sent++;
    } catch (e) { console.error("push failed", e); }
  }));
  return sent;
}
async function notifyAdminsOfJoin() {
  const owner = await getOwner();
  return pushTo(async (u) => {
    const rec = await getUser(u);
    return !!rec && !rec.disabled && isAdmin(u, rec, owner);
  });
}
async function recentJoins() {
  const s = usersStore();
  const { blobs } = await s.list();
  const all = await Promise.all(blobs.map(async ({ key }) => {
    const r = (await s.get(key, { type: "json" }))                  ;
    return r ? { user: key, name: r.name || key, created: r.created, self: !r.assigned && !r.createdBy } : null;
  }));
  return (all.filter(Boolean)         ).sort((a, b) => String(b.created).localeCompare(String(a.created))).slice(0, 10);
}

// The team code decides which team's space the new account joins.
async function signup(req         , context         ) {
  const body = await readBody(req);
  if (await spaceCtx.run(LEGACY, async () => !(await usersStore().list()).blobs.length)) {
    return spaceCtx.run(LEGACY, async () => {
      const first = envAdmins()[0];
      if (!first || clip(body.username, 20).trim().toLowerCase() !== first)
        return json({ error: "This site isn't set up yet." }, 403);
      if (body.agree !== true) return json({ error: "Read the privacy page and tick the box to agree first." }, 400);
      const r = await signupIn(req, context, { ...body, first: true });
      if (r.status === 200) await configStore().setJSON("owner", { user: clip(body.username, 20).trim().toLowerCase(), since: new Date().toISOString(), from: "setup" });
      return r;
    });
  }
  const codeTry = await tryOnce(limitKey("code", clientId(req, context)), LIMITS.code); // counted site-wide
  if (codeTry.wait) return tooMany(codeTry.wait);
  let space = await spaceForCode(body.code);
  if (SINGLE_TEAM && space !== LEGACY) space = null; // only The R.O.C.K.'s code works here
  const sx = space ? await getSpace(space) : null;
  if (!space || !sx || sx.status !== "approved") return json({ error: "Wrong team code" }, 401); // the try stays counted
  await forget(codeTry.t);
  return spaceCtx.run(space, () => signupIn(req, context, body));
}
// Bump this when the privacy page changes in a way people should agree to again.
const PRIVACY_VERSION = "2026-12";
async function signupIn(req         , context         , body     ) {
  if (!body.first && !(await signupsOpen())) return json({ error: "Sign-up is closed. Ask your scouting lead for a login." }, 403);
  if (body.agree !== true) return json({ error: "Read the privacy page and tick the box to agree first." }, 400);
  const name = clip(body.username, 20).trim();
  const user = name.toLowerCase();
  const pw = clip(body.password, 200);
  if (!USER_RE.test(user)) return json({ error: "Username: 3–20 letters, numbers or _" }, 400);
  if (pw.length < 8) return json({ error: "Password needs at least 8 characters" }, 400);
  // Names listed in ADMINS are for leads. Only the very first account (the owner setting up) may sign up as one;
  // after that the owner makes those accounts on the Accounts tab, so nobody with the team code can grab them.
  const envA = envAdmins();
  if (envA.includes(user) && !(user === envA[0] && !(await usersStore().list()).blobs.length))
    return json({ error: "That username is saved for a team lead. Ask the owner to make this account for you." }, 403);
  // Bot protection: one network can only make so many accounts in 15 minutes
  // (high enough for a whole team signing up on school Wi-Fi together).
  const newTry = await tryOnce(limitKey("newacct", clientId(req, context)), LIMITS.newAccounts); // counts accounts made
  const newWait = newTry.wait;
  if (newWait) return json({ error: `Lots of accounts were just made on this network. Try again in ${newWait} minute${newWait === 1 ? "" : "s"}, or ask a lead to make yours.` }, 429);
  const now = new Date().toISOString();
  const rec          = { name, salt: "", hash: "", created: now, tv: newTv(), privacyOk: PRIVACY_VERSION, privacyAt: now };
  await setPw(rec, pw);
  const { modified } = await usersStore().setJSON(user, rec, { onlyIfNew: true });
  if (!modified) {
    await forget(newTry.t);
    return json({ error: "That username is taken" }, 409);
  }
  await logAccountMade();
  const owner = await getOwner();
  const alert = notifyAdminsOfJoin().catch((e) => console.error(e));
  if (typeof (context       )?.waitUntil === "function") (context       ).waitUntil(alert);
  else await alert;
  return json({ token: await makeToken(user, rec.tv ?? 0), user, name, admin: isAdmin(user, rec, owner), owner: user === owner });
}

// The team number decides which space to sign in to. No number means The R.O.C.K. (older app versions).
// Someone uses a reset code a lead emailed them, and picks their own new password.
async function resetPw(req, context) {
  const body = await readBody(req);
  const num = SINGLE_TEAM ? "" : clip(body.team, 8).trim();
  let space = LEGACY;
  if (num) { space = await spaceForNum(num); if (!space) return json({ error: "We don't know that team number." }, 404); }
  const sx = await getSpace(space);
  if (!sx || sx.status !== "approved") return json({ error: "This team's space is turned off. Ask the person who runs Alpha Scouting." }, 403);
  return spaceCtx.run(space, async () => {
    const user = clip(body.username, 20).trim().toLowerCase(), code = clip(body.code, 40).toUpperCase().replace(/[^A-Z0-9]/g, ""), pw = clip(body.password, 200);
    const bad = () => json({ error: "That username and reset code don't match, or the code ran out. Ask your scouting lead for a new one." }, 400);
    if (pw.length < 8) return json({ error: "New password needs at least 8 characters" }, 400);
    const rec = USER_RE.test(user) ? await getUser(user) : null;
    if (!rec || !rec.reset) return bad();
    if (Date.now() > rec.reset.exp || (rec.reset.tries || 0) >= 5) { delete rec.reset; await putUser(user, rec); return bad(); }
    if (!(await pwOk(code, rec.reset))) { rec.reset.tries = (rec.reset.tries || 0) + 1; await putUser(user, rec); return bad(); }
    if (rec.disabled) return json({ error: "This account is turned off. Ask your scouting lead." }, 403);
    await setPw(rec, pw); delete rec.assigned; delete rec.mustChange; delete rec.reset; rec.tv = (rec.tv ?? 0) + 1; await putUser(user, rec); await logReset(user, user, rec.name, "used");
    const owner = await getOwner();
    return json({ token: await makeToken(user, rec.tv), user, name: rec.name || user, admin: isAdmin(user, rec, owner), owner: user === owner });
  });
}
async function login(req         , context         ) {
  const body = await readBody(req);
  const num = SINGLE_TEAM ? "" : clip(body.team, 8).trim();
  let space = LEGACY;
  if (num) {
    const found = await spaceForNum(num);
    if (!found) return json({ error: "We don't know that team number. If your team asked for a space, it may still be waiting, or it wasn't approved." }, 404);
    space = found;
  }
  const sx = await getSpace(space);
  if (!sx || sx.status !== "approved") return json({ error: "This team's space is turned off. Ask the person who runs Alpha Scouting." }, 403);
  return spaceCtx.run(space, () => loginIn(req, context, body));
}
async function loginIn(req         , context         , body     ) {
  const user = clip(body.username, 20).trim().toLowerCase();
  const pw = clip(body.password, 200);
  const net = clientId(req, context);
  const ipKey = limitKey("ip", net);
  const userNetKey = limitKey("usernet", `${user || "-"}|${net}`);
  const userKey = limitKey("user", user || "-");
  const tries = await Promise.all([tryOnce(ipKey, LIMITS.ip), tryOnce(userNetKey, LIMITS.userNet), tryOnce(userKey, LIMITS.user)]);
  const wait = Math.max(...tries.map((x) => x.wait));
  if (wait) {
    await Promise.all(tries.filter((x) => !x.wait).map((x) => forget(x.t)));
    return tooMany(wait);
  }
  const fail = async () => json({ error: "Wrong username or password" }, 401); // the tries stay counted
  const rec = USER_RE.test(user) ? await getUser(user) : null;
  if (!rec) return fail();
  if (!(await pwOk(pw, rec))) return fail();
  // A correct password: this try doesn't count, and this network's count for this account is cleared.
  await Promise.all([forget(tries[0].t), forget(tries[2].t), clearTries(userNetKey)]);
  if (rec.disabled) return json({ error: "This account is turned off. Ask your scouting lead." }, 403);
  const owner = await getOwner();
  return json({ token: await makeToken(user, rec.tv ?? 0), user, name: rec.name || user, admin: isAdmin(user, rec, owner), owner: user === owner });
}

async function allNotes() {
  const s = notesStore();
  const { blobs } = await s.list();
  const notes = await Promise.all(
    blobs.map(async (b) => {
      const v = await s.get(b.key, { type: "json" });
      return v ? { id: b.key, ...(v          ) } : null;
    }),
  );
  return notes.filter(Boolean)         ;
}

async function addNotes(req         , user        , rec         ) {
  const body = await req.json().catch(() => null);
  const list = (Array.isArray(body?.notes) ? body.notes.slice(0, 12) : []).filter((n     ) => n && typeof n === "object");
  if (!list.length) return json({ error: "Nothing to save" }, 400);
  const s = notesStore();
  const evs = await getEvents();
  const currentEv = evs.current;
  // A note saved offline keeps the event and time it was written, if they make sense.
  const evOk = (e         ) => typeof e === "string" && (e === "" || evs.events.some((x) => x.id === e));
  const atOk = (t         ) => typeof t === "string" && Date.parse(t) > Date.now() - 30 * 864e5 && Date.parse(t) < Date.now() + 5 * 60e3;
  const saved = [];
  for (const n of list) {
    const id = clip(n.id, 40).toLowerCase();
    const team = clip(n.team, 6).replace(/\D/g, "");
    if (!ID_RE.test(id) || !team) continue;
    const note = {
      team,
      match: clip(n.match, 10),
      author: user,
      scout: rec.name || user,
      tags: Array.isArray(n.tags) ? n.tags.slice(0, 12).map((t         ) => clip(t, 40)) : [],
      text: clip(n.text, 2000),
      event: evOk(n.event) ? n.event : currentEv || "",
      at: atOk(n.at) ? new Date(n.at).toISOString() : new Date().toISOString(),
    };
    await s.setJSON(id, note, { onlyIfNew: true });
    saved.push(id);
  }
  return json({ saved }, 201);
}

/* ---------- backup & restore (owner only) ----------
   A backup is one file with every note, event, schedule and account.
   It never contains readable passwords (only the scrambled form, so restored accounts can still sign in),
   the app's signing secret, or phone-alert keys. Restoring only ADDS what's missing; it never overwrites. */
const HEX_RE = /^[0-9a-f]{16,256}$/;
const ISO = (v         ) => (typeof v === "string" && !isNaN(Date.parse(v)) ? new Date(v).toISOString() : new Date().toISOString());
async function inChunks   (items     , fn                            , size = 25) {
  for (let i = 0; i < items.length; i += size) await Promise.all(items.slice(i, i + size).map(fn));
}

async function makeBackup(by        ) {
  const us = usersStore();
  const users        = [];
  await inChunks((await us.list()).blobs, async ({ key }) => {
    const r = (await us.get(key, { type: "json" }))                  ;
    if (!r) return;
    users.push({ user: key, name: r.name, salt: r.salt, hash: r.hash, algo: r.algo, created: r.created, admin: !!r.admin, disabled: !!r.disabled, createdBy: r.createdBy });
  });
  const ev = await getEvents();
  const schedules                          = {};
  for (const e of ev.events) { const b = await getSchedule(e.id); if (b.length) schedules[e.id] = b; }
  const none = await getSchedule("none");
  if (none.length) schedules.none = none;
  const picklists                           = {};
  const votes                                                         = {};
  for (const e of ev.events) {
    const pl      = await configStore().get(pickKey(e.id), { type: "json" });
    if (pl?.order?.length) picklists[e.id] = cleanOrder(pl.order);
    const v = await allVotes(e.id);
    if (Object.keys(v).length) votes[e.id] = v;
  }
  return {
    app: "rock-scout-notes", version: 1, space: sp(), made: new Date().toISOString(), by,
    notes: await allNotes(), events: ev, schedules, picklists, votes, settings: await getSettings(), users,
  };
}

async function restoreBackup(req         ) {
  const b      = await req.json().catch(() => null);
  if (!b || typeof b !== "object" || b.app !== "rock-scout-notes" || b.version !== 1)
    return json({ error: "That file isn't a Scout Notes backup." }, 400);
  // A backup only goes back into the team space it came from (older backups are all The R.O.C.K.'s).
  if ((typeof b.space === "string" ? b.space : LEGACY) !== sp()) return json({ error: "That backup is from a different team's space." }, 400);
  const added = { notes: 0, accounts: 0, events: 0, schedules: 0 };

  // Notes: put back any that are missing, exactly as they were.
  const ns = notesStore();
  const notes = (Array.isArray(b.notes) ? b.notes : []).slice(0, 20000);
  await inChunks(notes, async (n     ) => {
    const id = clip(n?.id, 40).toLowerCase();
    const team = clip(n?.team, 6).replace(/\D/g, "");
    if (!ID_RE.test(id) || !team) return;
    const author = clip(n.author, 20).toLowerCase();
    const note = {
      team, match: clip(n.match, 10), author: USER_RE.test(author) ? author : "",
      scout: clip(n.scout, 40), tags: Array.isArray(n.tags) ? n.tags.slice(0, 12).map((t         ) => clip(t, 40)) : [],
      text: clip(n.text, 2000), event: goodId(n.event) ? n.event : "", at: ISO(n.at),
    };
    const { modified } = await ns.setJSON(id, note, { onlyIfNew: true });
    if (modified) added.notes++;
  });

  // Accounts: put back any that were deleted. Existing accounts are left alone.
  await inChunks((Array.isArray(b.users) ? b.users : []).slice(0, 2000), async (u     ) => {
    const user = clip(u?.user, 20).toLowerCase();
    if (!USER_RE.test(user) || !HEX_RE.test(String(u.salt)) || !HEX_RE.test(String(u.hash))) return;
    const rec          = {
      name: clip(u.name, 20).trim() || user, salt: u.salt, hash: u.hash, ...(u.algo === "p2" ? { algo: "p2" } : {}), created: ISO(u.created),
      admin: u.admin === true, disabled: u.disabled === true,
      tv: 1 + Math.floor(Math.random() * 1e6), // any old sign-ins from before the delete stay signed out
      createdBy: USER_RE.test(String(u.createdBy)) ? u.createdBy : undefined,
    };
    const { modified } = await usersStore().setJSON(user, rec, { onlyIfNew: true });
    if (modified) added.accounts++;
  });

  // Events: add the ones that are missing. Keep the current event as it is now (unless none is set).
  const now = await getEvents();
  const have = new Set(now.events.map((e) => e.id));
  const restored = cleanEvents(b.events?.events).filter((e) => !have.has(e.id) && b.events.events.some((x     ) => x?.id === e.id));
  if (restored.length) {
    const events = [...now.events, ...restored].slice(0, 100);
    const cur = now.current ?? (events.some((e) => e.id === b.events?.current) ? b.events.current : null);
    await configStore().setJSON("events", { events, current: cur });
    added.events = restored.length;
  }

  // Schedules: only fill in events that have no schedule right now.
  for (const [ev, blocks] of Object.entries(b.schedules && typeof b.schedules === "object" ? b.schedules : {}).slice(0, 100)) {
    if (ev !== "none" && !goodId(ev)) continue;
    if ((await getSchedule(ev)).length) continue;
    const clean = cleanBlocks(blocks);
    if (!clean.length) continue;
    await configStore().setJSON(schedKey(ev), { blocks: clean, updated: new Date().toISOString(), by: "restore" });
    added.schedules++;
  }

  // Picklists and votes: only fill in what's missing.
  for (const [ev, order] of Object.entries(b.picklists && typeof b.picklists === "object" ? b.picklists : {}).slice(0, 100)) {
    if (!goodId(ev) || (await configStore().get(pickKey(ev)))) continue;
    const o = cleanOrder(order);
    if (o.length) await configStore().setJSON(pickKey(ev), { order: o, updated: new Date().toISOString(), by: "restore" });
  }
  for (const [ev, byUser] of Object.entries(b.votes && typeof b.votes === "object" ? b.votes : {}).slice(0, 100)) {
    if (!goodId(ev) || !byUser || typeof byUser !== "object") continue;
    for (const [u, vs] of Object.entries(byUser          ).slice(0, 2000)) {
      const v = cleanVotes(vs);
      if (USER_RE.test(u) && Object.keys(v).length) await configStore().setJSON(voteKey(ev, u), v, { onlyIfNew: true });
    }
  }

  const parts = [`${added.notes} note${added.notes === 1 ? "" : "s"}`, `${added.accounts} account${added.accounts === 1 ? "" : "s"}`,
    `${added.events} event${added.events === 1 ? "" : "s"}`, `${added.schedules} schedule${added.schedules === 1 ? "" : "s"}`];
  return json({ ok: true, added, message: `Restored ${parts.join(", ")}. Anything already in the app was left as it is.` });
}

async function deleteNote(req         , user        , admin         ) {
  const id = new URL(req.url).searchParams.get("id") ?? "";
  if (!ID_RE.test(id)) return json({ error: "Bad id" }, 400);
  const s = notesStore();
  const note      = await s.get(id, { type: "json" });
  if (!note) return json({ ok: true });
  // Scouts delete only their own notes. Notes with no owner (from a deleted account) are for admins.
  if (!admin && note.author !== user) return json({ error: "You can only delete your own notes" }, 403);
  await s.delete(id);
  return json({ ok: true });
}

/* ---------- admin ---------- */
async function listUsers(me        ) {
  const ownerName = await getOwner();
  const owner = me === ownerName;
  const s = usersStore();
  const { blobs } = await s.list();
  const notes = await allNotes();
  const counts                         = {};
  notes.forEach((n) => n.author && (counts[n.author] = (counts[n.author] || 0) + 1));
  const envA = envAdmins();
  const users = await Promise.all(
    blobs.map(async ({ key }) => {
      const r = (await s.get(key, { type: "json" }))                  ;
      if (!r) return null;
      if (r.assigned) { delete r.assigned; r.mustChange = true; await s.setJSON(key, r); } // wipe readable passwords saved by older versions
      return {
        user: key,
        name: r.name || key,
        created: r.created,
        admin: r.admin === true || envA.includes(key) || key === ownerName,
        isOwner: key === ownerName,
        lockedAdmin: envA.includes(key),
        disabled: !!r.disabled,
        assigned: !!r.assigned,
        password: null,
        mustChange: !!r.mustChange || !!r.assigned,
        notes: counts[key] || 0,
      };
    }),
  );
  return json({ users: users.filter(Boolean), owner, signupsOpen: await signupsOpen() });
}

async function adminAction(req         , me        , owner        ) {
  const iAmOwner = me === owner;
  const body = await readBody(req);
  const action = clip(body.action, 30);

  if (action === "signups") {
    const open = body.open === true;
    await saveSettings({ signupsOpen: open });
    return json({ ok: true, message: open ? "Scouts can sign up with the team code." : "Sign-up is closed. Only you and admins can make accounts." });
  }
  if (action === "forceUpdate") {
    if (!iAmOwner) return json({ error: "Only the owner can update everyone's app" }, 403);
    await configStore().setJSON("force-update", { token: randomBytes(6).toString("hex"), at: new Date().toISOString(), by: me });
    return json({ ok: true, message: "Done. Every open app will reload within about 15 seconds." });
  }
  if (action === "scheduleTab") {
    if (!iAmOwner) return json({ error: "Only the owner can turn the Schedule tab on or off" }, 403);
    const on = body.on === true;
    await saveSettings({ scheduleOn: on });
    return json({ ok: true, message: on ? "Scouts can now see the Schedule tab." : "The Schedule tab is hidden from scouts." });
  }
  if (action === "create") {
    const name = clip(body.user, 20).trim();
    const user = name.toLowerCase();
    const pw = clip(body.password, 200);
    if (!USER_RE.test(user)) return json({ error: "Username: 3–20 letters, numbers or _" }, 400);
    if (pw.length < 8) return json({ error: "Password needs at least 8 characters" }, 400);
    const rec          = { name, salt: "", hash: "", created: new Date().toISOString(), tv: newTv(), mustChange: true, createdBy: me };
    await setPw(rec, pw);
    const { modified } = await usersStore().setJSON(user, rec, { onlyIfNew: true });
    if (!modified) return json({ error: "That username is taken" }, 409);
    await logAccountMade();
    return json({ ok: true, password: pw, message: `Created ${name}. Their password is ${pw}. Give it to them now: it won't be shown again. They'll pick their own the first time they sign in.` });
  }

  const target = clip(body.user, 20).toLowerCase();
  if (!USER_RE.test(target)) return json({ error: "Unknown account" }, 400);
  const rec = await getUser(target);
  if (!rec) return json({ error: "Unknown account" }, 404);
  const self = target === me;
  const locked = envAdmins().includes(target);
  const targetIsAdmin = isAdmin(target, rec, owner);
  // Owner manages everyone but themself; admins manage regular scouts only.
  const canManage = iAmOwner ? !self : !targetIsAdmin && target !== owner;

  if (action === "transfer") {
    if (!iAmOwner) return json({ error: "Only the owner can give away ownership" }, 403);
    if (self) return json({ error: "You're already the owner" }, 400);
    if (rec.disabled) return json({ error: "Turn this account back on first" }, 400);
    rec.admin = true;
    await putUser(target, rec);
    const mine = await getUser(me);
    if (mine) { mine.admin = true; await putUser(me, mine); }
    await configStore().setJSON("owner", { user: target, since: new Date().toISOString(), from: me });
    return json({ ok: true, message: `${rec.name} is now the owner. You're an admin.` });
  }
  if ((action === "promote" || action === "demote") && !iAmOwner)
    return json({ error: "Only the owner can add or remove admins" }, 403);
  if (["reset", "resetcode", "signout", "disable", "enable", "delete"].includes(action) && !canManage)
    return json({ error: self ? "You can't do that to your own account" : "Only the owner can change admin accounts" }, 403);
  if (target === owner && action !== "signout")
    return json({ error: "Give ownership to someone else first" }, 400);

  switch (action) {
    case "resetcode": {
      // A one-time code the lead emails to the person. Only a scrambled copy is kept, and no email address.
      const alpha = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
      const code = [...crypto.getRandomValues(new Uint8Array(8))].map((x) => alpha[x % alpha.length]).join("");
      const tmp = {}; await setPw(tmp, code);
      rec.reset = { salt: tmp.salt, algo: tmp.algo, hash: tmp.hash, exp: Date.now() + 48 * 3600e3, tries: 0 };
      await putUser(target, rec);
      await logReset(me, target, rec.name, "code");
      return json({ ok: true, code, user: target, name: rec.name, message: `Reset code made for ${rec.name}. It works once, for 48 hours.` });
    }
    case "reset":
      // Leads can't type a password for someone (they'd know it). They send a reset code instead.
      return json({ error: "Leads can't set someone's password. Email them a reset code instead, so only they know their new password." }, 400);
    case "signout": {
      rec.tv = (rec.tv ?? 0) + 1;
      await putUser(target, rec);
      return json({ ok: true, message: `${rec.name} was signed out on every device.` });
    }
    case "disable":
    case "enable": {
      if (self) return json({ error: "You can't turn off your own account" }, 400);
      if (locked && action === "disable") return json({ error: "This admin is set in Netlify and can't be turned off here" }, 400);
      rec.disabled = action === "disable";
      if (rec.disabled) rec.tv = (rec.tv ?? 0) + 1;
      await putUser(target, rec);
      return json({ ok: true, message: `${rec.name} ${rec.disabled ? "can no longer sign in" : "can sign in again"}.` });
    }
    case "promote":
    case "demote": {
      if (action === "demote" && (self || locked))
        return json({ error: self ? "You can't remove your own admin access" : "This admin is set in Netlify and can't be removed here" }, 400);
      rec.admin = action === "promote";
      await putUser(target, rec);
      return json({ ok: true, message: `${rec.name} is ${rec.admin ? "now an admin" : "no longer an admin"}.` });
    }
    case "delete": {
      if (self) return json({ error: "You can't delete your own account" }, 400);
      if (locked) return json({ error: "This admin is set in Netlify and can't be deleted here" }, 400);
      let removed = 0;
      if (body.withNotes === true) {
        const s = notesStore();
        for (const n of await allNotes()) {
          if (n.author === target) {
            await s.delete(n.id);
            removed++;
          }
        }
      }
      await forgetUser(target);
      await usersStore().delete(target);
      return json({ ok: true, message: `Deleted ${rec.name}${body.withNotes ? ` and ${removed} note${removed === 1 ? "" : "s"}` : ""}.` });
    }
  }
  return json({ error: "Unknown action" }, 400);
}

/* ---------- asking for a team space, and approving it ---------- */
const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,100}\.[a-z]{2,24}$/i;
const MAX_WAITING = 30;
async function spaceRequest(req         , context         ) {
  if (SINGLE_TEAM) return json({ error: "This app is for The R.O.C.K. only." }, 403);
  const body = await readBody(req);
  const tryKey = limitKey("spacereq", clientId(req, context));
  const t = await tryOnce(tryKey, 3);
  if (t.wait) return json({ error: `Lots of requests came from this network. Try again in ${t.wait} minute${t.wait === 1 ? "" : "s"}.` }, 429);
  const undo = async (r          ) => { await forget(t.t); return r; }; // a request that didn't go in doesn't count
  const name = clip(body.name, 40).trim();
  const teams = cleanTeams(body.teams);
  const site = cleanSite(body.site);
  if (site === null) return undo(json({ error: "That website doesn't look right. Use something like https://yourteam.org" }, 400));
  const o = obj(body.owner), c = obj(body.contact);
  const ownerName = clip(o.username, 20).trim(), ownerUser = ownerName.toLowerCase(), pw = clip(o.password, 200);
  const email = clip(c.email, 120).trim();
  if (name.length < 2) return undo(json({ error: "Give your team a name (like Operation Orange)." }, 400));
  if (!teams.length) return undo(json({ error: "Add at least one team number." }, 400));
  if (teams.some((x) => !x.name)) return undo(json({ error: "Give each team number its team name." }, 400));
  if (!USER_RE.test(ownerUser)) return undo(json({ error: "Owner username: 3–20 letters, numbers or _" }, 400));
  if (pw.length < 8) return undo(json({ error: "The owner password needs at least 8 characters." }, 400));
  if (email && !EMAIL_RE.test(email)) return undo(json({ error: "That email doesn't look right." }, 400));
  if (body.agree !== true) return undo(json({ error: "Your team's adult mentor needs to OK this request, and you need to agree to the terms." }, 400));
  const rawNums = (Array.isArray(body.teams) ? body.teams : []).map((x) => String(x?.num ?? "").trim()).filter(Boolean);
  const twice = rawNums.find((n, i) => rawNums.indexOf(n) !== i);
  if (twice) return undo(json({ error: `Team ${twice} is listed twice.` }, 400));
  const all = await allSpaces();
  for (const x of teams) {
    if (all.some((y) => y.status === "approved" && y.change && y.change.teams.some((z) => z.num === x.num)))
      return undo(json({ error: `Another team already asked to add team ${x.num}. It's waiting for approval.` }, 409));
    const owner = await spaceForNum(x.num);
    if (owner) return undo(json({ error: `Team ${x.num} already has a space. Ask its lead for the team code.` }, 409));
    if (all.some((y) => livePending(y) && y.teams.some((z) => z.num === x.num)))
      return undo(json({ error: `Someone already asked for a space for team ${x.num}. It's waiting for approval.` }, 409));
  }
  if (all.filter(livePending).length >= MAX_WAITING) return undo(json({ error: "Lots of teams are waiting for approval right now. Try again in a few days." }, 429));
  const id = "t" + randomBytes(5).toString("hex");
  const po = { user: ownerUser, name: ownerName };
  await setPw(po, pw);
  const rec        = {
    id, name, teams, site, status: "pending", created: new Date().toISOString(),
    contact: { name: clip(c.name, 60).trim(), email, note: clip(c.note, 300).trim() },
    pendingOwner: po,
  };
  await spacesStore().setJSON(`space-${id}`, rec, { onlyIfNew: true });
  await logSite("request", name);
  return json({ ok: true, message: `Thanks! Your request for ${name} is in. Once it's approved, sign in with team number ${teams[0].num} and the owner login you just made.` });
}
const spaceView = async (x       ) => ({
  ...publicSpace(x), status: x.status === "pending" && !livePending(x) ? "expired" : x.status, created: x.created, decided: x.decided ?? null, contact: x.contact,
  owner: x.pendingOwner?.name ?? null,
  change: x.status === "approved" ? x.change ?? null : null,
  members: ["approved", "suspended"].includes(x.status) ? (await spaceCtx.run(x.id, () => usersStore().list())).blobs.length : 0,
});
async function siteSpaces(req         ) {
  if (SINGLE_TEAM) return json({ error: "This app is for The R.O.C.K. only." }, 403);
  if (req.method === "GET") return json({ spaces: await Promise.all((await allSpaces()).map(spaceView)) });
  const body = await readBody(req);
  const now = new Date().toISOString();
  if (body.action === "rejectAll") {
    let n = 0;
    for (const x of await allSpaces()) if (x.status === "pending" && typeof (await updateSpace(x.id, (c) => (c.status === "pending" ? { ...c, status: "rejected", decided: now, pendingOwner: null } : "done"))) !== "string") n++;
    return json({ ok: true, message: `Turned down ${n} waiting request${n === 1 ? "" : "s"}.` });
  }
  const id = clip(body.id, 24);
  const x = await getSpace(id);
  if (!x || id === LEGACY) return json({ error: "Unknown team space" }, 404);
  if (body.action === "approve") {
    if (x.status !== "pending" || !x.pendingOwner) return json({ error: "That request isn't waiting for approval" }, 400);
    if (!livePending(x)) return json({ error: `That request is more than ${WAIT_DAYS} days old. Ask them to send a new one.` }, 400);
    // Claim each team number; stop if another space got one first.
    const claimed           = [];
    for (const t of x.teams) {
      const r      = await spacesStore().set(`num-${t.num}`, id, { onlyIfNew: true });
      if (r?.modified === false && (await spacesStore().get(`num-${t.num}`)) !== id) {
        for (const n of claimed) await spacesStore().delete(`num-${n}`);
        return json({ error: `Team ${t.num} already has a space, so this request can't be approved as it is.` }, 409);
      }
      claimed.push(t.num);
    }
    const po = x.pendingOwner;
    // Only one decision can win (two taps, or approve and turn down at the same moment).
    const won = await updateSpace(id, (c) => (c.status === "pending" && c.pendingOwner ? { ...c, status: "approved", decided: now, pendingOwner: null } : "That request was already handled."));
    if (typeof won === "string") {
      const cur = await getSpace(id);
      if (cur?.status !== "approved") await syncNums(id, []);
      return json({ error: won }, 409);
    }
    const code = newCode();
    await spaceCtx.run(id, async () => {
      await usersStore().setJSON(po.user, { name: po.name, salt: po.salt, algo: po.algo, hash: po.hash, created: now, tv: newTv(), admin: true, privacyOk: PRIVACY_VERSION, privacyAt: now }           , { onlyIfNew: true });
      await configStore().setJSON("owner", { user: po.user, since: now, from: "approval" });
      await saveSettings({ signupsOpen: true });
      await setTeamCode(code);
    });
    return json({ ok: true, message: `${x.name} is approved. Their owner can sign in with team number ${x.teams[0].num}.` });
  }
  if (body.action === "approveChange") {
    const ch = x.change;
    if (!ch || x.status !== "approved") return json({ error: "That team has no change waiting." }, 400);
    // Claim any new numbers; stop if another space has one.
    const fresh = ch.teams.filter((t      ) => !x.teams.some((o      ) => o.num === t.num)), claimed           = [];
    for (const t of fresh) {
      const r      = await spacesStore().set(`num-${t.num}`, id, { onlyIfNew: true });
      if (r?.modified === false && (await spacesStore().get(`num-${t.num}`)) !== id) {
        for (const n of claimed) await spacesStore().delete(`num-${n}`);
        return json({ error: `Team ${t.num} already belongs to another team's space, so this change can't go through. Turn it down.` }, 409);
      }
      claimed.push(t.num);
    }
    const next = await updateSpace(id, (c) => (c.change ? { ...c, name: ch.name, teams: ch.teams, site: ch.site ?? c.site ?? "", change: null } : "That change was already handled."));
    if (typeof next === "string") { for (const n of claimed) await spacesStore().delete(`num-${n}`); return json({ error: next }, 409); }
    await syncNums(id, next.teams.map((t      ) => t.num));
    return json({ ok: true, message: `Approved the change for ${next.name}.` });
  }
  if (body.action === "rejectChange") {
    const next = await updateSpace(id, (c) => (c.change ? { ...c, change: null } : "That change was already handled."));
    if (typeof next === "string") return json({ error: next }, 409);
    return json({ ok: true, message: `Turned down ${x.name}'s change.` });
  }
  if (body.action === "reject") {
    const r = await updateSpace(id, (c) => (c.status === "pending" ? { ...c, status: "rejected", decided: now, pendingOwner: null } : "That request isn't waiting for approval"));
    if (typeof r === "string") return json({ error: r }, 409);
    return json({ ok: true, message: `Turned down ${x.name}'s request.` });
  }
  if (body.action === "remove") {
    // Deletes a team's space for good: its accounts, notes and settings, then frees its numbers and code.
    if (id === LEGACY) return json({ error: "The R.O.C.K.'s own space can't be removed." }, 400);
    await spaceCtx.run(id, async () => {
      for (const st of [notesStore(), usersStore(), configStore(), pushStore()]) {
        const { blobs } = await st.list();
        for (const b of blobs) await st.delete(b.key);
      }
    });
    const { blobs } = await spacesStore().list();
    for (const b of blobs) {
      if ((b.key.startsWith("num-") || b.key.startsWith("code-")) && (await spacesStore().get(b.key)) === id) await spacesStore().delete(b.key);
    }
    await spacesStore().delete(`space-${id}`);
    return json({ ok: true, message: `Removed ${x.name}. Its accounts and notes are deleted and its team numbers are free again.` });
  }
  if (body.action === "suspend" || body.action === "restore") {
    const to = body.action === "suspend" ? "suspended" : "approved";
    const r = await updateSpace(id, (c) => (["approved", "suspended"].includes(c.status) ? { ...c, status: to, decided: now } : "Only approved spaces can be turned off or on"));
    if (typeof r === "string") return json({ error: r }, 400);
    return json({ ok: true, message: to === "suspended" ? `${x.name} is turned off. Its members are signed out until you turn it back on.` : `${x.name} is back on.` });
  }
  if (body.action === "removeNum") {
    // Take one team number off a space; it's free for others afterwards.
    const num = clip(body.num, 8).trim();
    if (!["approved", "suspended"].includes(x.status)) return json({ error: "Only approved spaces have numbers to remove." }, 400);
    if (!x.teams.some((t) => t.num === num)) return json({ error: `${x.name} doesn't have team ${num}.` }, 400);
    if (x.teams.length < 2) return json({ error: "That's this space's only team number. Use Remove team to remove the whole space." }, 400);
    const next = await updateSpace(id, (c) => ({ ...c, teams: c.teams.filter((t) => t.num !== num) }));
    if (typeof next === "string") return json({ error: next }, 409);
    await syncNums(id, next.teams.map((t) => t.num));
    return json({ ok: true, message: `Removed team ${num} from ${x.name}. That number is free again.` });
  }
  if (body.action === "addTeam") {
    // New team numbers for an approved space go through the site owner.
    const [t] = cleanTeams([{ num: body.num, name: body.name, bg: "#555b66", fg: "#ffffff" }]);
    if (!t || !t.name) return json({ error: "Give the team number and its name." }, 400);
    if (x.status !== "approved") return json({ error: "Only approved spaces can get more team numbers" }, 400);
    if (x.teams.length >= 6) return json({ error: "A space can have up to 6 team numbers." }, 400);
    if (await spaceForNum(t.num)) return json({ error: `Team ${t.num} already has a space.` }, 409);
    if ((await allSpaces()).some((y) => livePending(y) && y.teams.some((z) => z.num === t.num))) return json({ error: `Team ${t.num} is in a request waiting for approval.` }, 409);
    const r      = await spacesStore().set(`num-${t.num}`, id, { onlyIfNew: true });
    if (r?.modified === false) return json({ error: `Team ${t.num} was just taken.` }, 409);
    const next = await updateSpace(id, (c) => ({ ...c, teams: [...c.teams.filter((y) => y.num !== t.num), t].slice(0, 6) }));
    return json({ ok: true, message: `Added team ${t.num} to ${x.name}. Their owner can set its bumper colors.`, space: typeof next === "string" ? null : publicSpace(next) });
  }
  return json({ error: "Unknown action" }, 400);
}

/* ---------- a space's own settings: team names, numbers, bumper colors, team code ---------- */
async function spaceSettings(req         , user        , owner        , admin         , sx       ) {
  if (req.method === "GET") return json({ space: publicSpace(sx), code: admin ? await teamCode() : null, change: user === owner ? sx.change ?? null : null });
  if (user !== owner) return json({ error: "Only your team's owner can change team settings" }, 403);
  const body = await readBody(req);
  if (body.action === "newCode") {
    const code = newCode();
    await setTeamCode(code);
    return json({ ok: true, code, message: "New team code made. The old one doesn't work anymore." });
  }
  if (body.action === "cancelChange") {
    const next = await updateSpace(sp(), (cur) => (cur.change ? { ...cur, change: null } : "There's no change waiting."));
    if (typeof next === "string") return json({ error: next }, 400);
    return json({ ok: true, message: "Your change request was cancelled." });
  }
  if (body.action !== "save") return json({ error: "Unknown action" }, 400);
  if (typeof body.name === "string" && !body.name.trim()) return json({ error: "Give your team a name." }, 400);
  const name = clip(body.name, 40).trim() || sx.name;
  const teams = cleanTeams(body.teams);
  const site = body.site === undefined ? (sx.site || "") : cleanSite(body.site);
  if (site === null) return json({ error: "That website doesn't look right. Use something like https://yourteam.org" }, 400);
  if (!teams.length) return json({ error: "Keep at least one team number." }, 400);
  if (SINGLE_TEAM && teams.some((t) => !["144", "325"].includes(t.num))) return json({ error: "R.O.C.K. Scout Notes is only for teams 144 and 325." }, 400);
  if (teams.some((x) => !x.name)) return json({ error: "Give each team number its team name." }, 400);
  // Team names, numbers and colors are how other teams recognize each other, so a team can't change
  // them on its own: the change waits for the site owner's OK. (The site owner runs The R.O.C.K.'s
  // space and saves its own settings directly.)
  const fresh = teams.filter((t) => !sx.teams.some((o) => o.num === t.num));
  if (sp() !== LEGACY) {
    if (name === sx.name && site === (sx.site || "") && JSON.stringify(teams) === JSON.stringify(sx.teams)) return json({ error: "Nothing changed." }, 400);
    const rawNums = (Array.isArray(body.teams) ? body.teams : []).map((x) => String(x?.num ?? "").trim()).filter(Boolean);
    const twice = rawNums.find((n, i) => rawNums.indexOf(n) !== i);
    if (twice) return json({ error: `Team ${twice} is listed twice.` }, 400);
    const others = (await allSpaces()).filter((y) => y.id !== sp());
    for (const t of fresh) {
      const holder = await spaceForNum(t.num);
      if (holder && holder !== sp()) return json({ error: `Team ${t.num} already belongs to another team's space.` }, 409);
      if (others.some((y) => (livePending(y) || (y.status === "approved" && y.change)) && (y.status === "pending" ? y.teams : y.change.teams).some((z) => z.num === t.num)))
        return json({ error: `Another team already asked for team ${t.num}. It's waiting for approval.` }, 409);
    }
    const change = { name, teams, site, asked: new Date().toISOString() };
    const next = await updateSpace(sp(), (cur) => ({ ...cur, change }));
    if (typeof next === "string") return json({ error: next }, 409);
    return json({ ok: true, pending: true, change, space: publicSpace(sx), message: "Sent to the site owner. Your team's name, numbers, colors and website change once they approve it." });
  }
  for (const t of fresh) {
    if ((await spaceForNum(t.num)) && (await spaceForNum(t.num)) !== sp()) return json({ error: `Team ${t.num} already belongs to another team's space.` }, 409);
    if ((await allSpaces()).some((y) => livePending(y) && y.teams.some((z) => z.num === t.num))) return json({ error: `Team ${t.num} is in a request waiting for approval.` }, 409);
    const r      = await spacesStore().set(`num-${t.num}`, sp(), { onlyIfNew: true });
    if (r?.modified === false && (await spacesStore().get(`num-${t.num}`)) !== sp()) return json({ error: `Team ${t.num} was just taken by another team's space.` }, 409);
  }
  const next = await updateSpace(sp(), (cur) => ({ ...cur, name, teams, site })); // keeps the current status
  if (typeof next === "string") return json({ error: next }, 409);
  await syncNums(sp(), next.teams.map((t) => t.num));
  return json({ ok: true, space: publicSpace(next), message: "Team settings saved." });
}

export default async (req, context) => {
  const path = new URL(req.url).pathname;
  try {
    if (path === "/api/signup" && req.method === "POST") return await signup(req, context);
    if (path === "/api/login" && req.method === "POST") return await login(req, context);
    if (path === "/api/resetpw" && req.method === "POST") return await resetPw(req, context);
    if (path === "/api/directory" && req.method === "GET") return json({ teams: await directory(), spaces: SINGLE_TEAM ? [] : await spaceList() });
    if (path === "/api/space-request" && req.method === "POST") return await spaceRequest(req, context);
    // Everything else happens inside the space the sign-in token belongs to.
    return await spaceCtx.run(tokenSpace(req), () => inSpace(req, context, path));
  } catch (e) {
    console.error(e);
    return json({ error: "Server error" }, 500);
  }
};

async function inSpace(req         , context         , path        ) {
  {
    const sx = await getSpace(sp());
    if (!sx || sx.status !== "approved") return json({ error: "Please sign in" }, 401); // a turned-off space signs everyone out
    const who = await readToken(req);
    if (!who) return json({ error: "Please sign in" }, 401);
    const { user, rec } = who;
    const owner = await getOwner();
    const admin = isAdmin(user, rec, owner);

    if (path === "/api/me") {
      const st = await getSettings();
      return json({ user, name: rec.name || user, admin, owner: user === owner, scheduleOn: st.scheduleOn, pickView: st.pickView, pickVote: st.pickVote, pickMove: st.pickMove, joins: admin ? await recentJoins() : [], resets: user === owner ? await recentResets() : [], site: !SINGLE_TEAM && sp() === LEGACY && user === owner ? await recentSite() : [],
        space: publicSpace(sx), siteAdmin: !SINGLE_TEAM && sp() === LEGACY && user === owner, privacyOk: rec.privacyOk === PRIVACY_VERSION, mustChange: !!rec.mustChange || !!rec.assigned });
    }
    if (path === "/api/agree" && req.method === "POST") {
      // Someone who already had an account agrees to the current privacy page.
      const body       = await readBody(req);
      if (body.version !== PRIVACY_VERSION) return json({ error: "The privacy page changed. Reload the app and read it again." }, 409);
      const fresh = await getUser(user);
      if (!fresh) return json({ error: "Please sign in" }, 401);
      fresh.privacyOk = PRIVACY_VERSION;
      fresh.privacyAt = new Date().toISOString();
      await usersStore().setJSON(user, fresh);
      return json({ ok: true });
    }
    if (path === "/api/account" && req.method === "POST") {
      // A scout deletes their own account (password required).
      const body      = await readBody(req);
      if (body.action === "setpw") {
        // Pick your own password. Right after a lead set one, no current password is needed.
        const np = clip(body.newPassword, 200);
        if (np.length < 8) return json({ error: "Your new password needs at least 8 characters." }, 400);
        const fresh = await getUser(user);
        if (!fresh) return json({ error: "Please sign in" }, 401);
        if (!fresh.mustChange && !fresh.assigned) {
          if (!(await pwOk(clip(body.password, 200), fresh))) return json({ error: "Your current password isn't right." }, 401);
        }
        if (await pwOk(np, fresh)) return json({ error: "Pick a new password, not the one you were given." }, 400);
        await setPw(fresh, np);
        delete fresh.assigned; delete fresh.mustChange; fresh.tv = (fresh.tv ?? 0) + 1; // signs out other devices
        await usersStore().setJSON(user, fresh);
        return json({ ok: true, token: await makeToken(user, fresh.tv), message: "Your new password is saved." });
      }
      if (body.action !== "delete") return json({ error: "Unknown action" }, 400);
      if (user === owner) return json({ error: "You're the owner. Give ownership to someone else on the Accounts tab first." }, 400);
      const userNetKey = limitKey("usernet", `${user}|${clientId(req, context)}`);
      const delTry = await tryOnce(userNetKey, LIMITS.userNet);
      if (delTry.wait) return tooMany(delTry.wait);
      if (!(await pwOk(clip(body.password, 200), rec))) return json({ error: "That password isn't right." }, 401);
      await forget(delTry.t);
      let removed = 0;
      if (body.withNotes === true) {
        for (const n of await allNotes()) if (n.author === user) { await notesStore().delete(n.id); removed++; }
      }
      const ps = pushStore();
      for (const { key } of (await ps.list()).blobs) { const s      = await ps.get(key, { type: "json" }); if (s?.user === user) await ps.delete(key); }
      await forgetUser(user);
      await usersStore().delete(user);
      return json({ ok: true, removed });
    }
    if (path === "/api/team") {
      // Everyone signed in can see the crew: names, roles, join dates, note counts. No passwords or usernames.
      const s = usersStore();
      const { blobs } = await s.list();
      const counts                         = {};
      (await allNotes()).forEach((n     ) => n.author && (counts[n.author] = (counts[n.author] || 0) + 1));
      const members = (await Promise.all(blobs.map(async ({ key }) => {
        const r = (await s.get(key, { type: "json" }))                  ;
        if (!r || r.disabled) return null;
        return { name: r.name || key, role: key === owner ? "owner" : isAdmin(key, r, owner) ? "admin" : "scout", joined: r.created, notes: counts[key] || 0, me: key === user };
      }))).filter(Boolean);
      return json({ members });
    }
    if (path === "/api/push") {
      if (!admin) return json({ error: "Join alerts are for admins" }, 403);
      const body      = req.method === "POST" ? await readBody(req) : {};
      if (req.method === "GET") {
        const { blobs } = await pushStore().list();
        let mine = 0;
        for (const { key } of blobs) { const s      = await pushStore().get(key, { type: "json" }); if (s?.user === user) mine++; }
        return json({ key: (await getVapid()).pub, devices: mine });
      }
      if (body.action === "subscribe") {
        const ep = clip(body.endpoint, 1000);
        if (!/^https:\/\//.test(ep)) return json({ error: "Bad subscription" }, 400);
        await pushStore().setJSON(subKey(ep), { user, endpoint: ep, created: new Date().toISOString() });
        return json({ ok: true });
      }
      if (body.action === "unsubscribe") {
        await pushStore().delete(subKey(clip(body.endpoint, 1000)));
        return json({ ok: true });
      }
      if (body.action === "test") {
        const n = await pushTo(async (u) => u === user);
        return json({ ok: true, sent: n });
      }
      return json({ error: "Unknown action" }, 400);
    }
    if (path === "/api/space") return await spaceSettings(req, user, owner, admin, sx);
    if (path === "/api/spaces") {
      // Approving and managing team spaces: only the owner of The R.O.C.K.'s space (who runs the site).
      if (!(sp() === LEGACY && user === owner)) return json({ error: "Only the site owner can do that" }, 403);
      return await siteSpaces(req);
    }
    if (path === "/api/schedule") {
      const asked = new URL(req.url).searchParams.get("event");
      if (asked && asked !== "none" && !goodId(asked)) return json({ error: "Unknown event" }, 400);
      const evq = asked || (await getEvents()).current || "none";
      if (req.method === "GET") return await scheduleView(admin, evq);
      if (req.method === "POST") {
        if (!admin) return json({ error: "Only admins can change the schedule" }, 403);
        const body = await readBody(req);
        if (Array.isArray(body.changes)) {
          // Match-by-match grid: only the spots this admin changed, merged with everyone else's.
          const next = await updateJSON(configStore(), schedKey(evq), (cur) => ({
            blocks: applyChanges(Array.isArray(cur?.blocks) ? cur.blocks : [], body.changes), updated: new Date().toISOString(), by: user,
          }));
          return json({ ok: true, blocks: next.blocks });
        }
        if (!Array.isArray(body.blocks)) return json({ error: "Nothing to save" }, 400); // never wipe on a garbled request
        const blocks = cleanBlocks(body.blocks);
        await configStore().setJSON(schedKey(evq), { blocks, updated: new Date().toISOString(), by: user });
        return json({ ok: true, blocks });
      }
    }
    if (path === "/api/myschedule") {
      const { scheduleOn } = await getSettings();
      if (!scheduleOn && !admin) return json({ on: false, events: [] });
      const { events, current } = await getEvents();
      const out = [];
      for (const e of events) {
        const ms = e.tba ? (await readMatches(e.id))?.matches ?? [] : [];
        const teamAt = (n        , slot        ) => {
          const m = ms.find((x) => x.n === n);
          return m ? (slot[0] === "R" ? m.red : m.blue)[+slot[1] - 1] || "" : "";
        };
        const blocks = (await getSchedule(e.id))
          .map((b) => ({
            from: b.from,
            to: b.to,
            note: b.note,
            slots: Object.entries(b.slots).filter(([, u]) => u === user).map(([k]) => k),
            slotTeams: b.from === b.to ? Object.fromEntries(Object.entries(b.slots).filter(([, u]) => u === user).map(([k]) => [k, teamAt(b.from, k)])) : {},
            teams: (b.watches || []).filter((w) => w.scout === user).map((w) => w.team),
          }))
          .filter((b) => b.slots.length || b.teams.length);
        if (blocks.length) out.push({ id: e.id, name: e.name, start: e.start, end: e.end, location: e.location, current: e.id === current, blocks });
      }
      return json({ on: scheduleOn, events: out });
    }
    if (path === "/api/matches") {
      const url = new URL(req.url);
      const ev = url.searchParams.get("event") || "";
      if (!goodId(ev)) return json({ error: "Pick an event" }, 400);
      if (req.method === "POST") return await saveMatches(req, admin);
      return json(await getMatches(ev, url.searchParams.get("refresh") === "1"));
    }
    if (path === "/api/picklist") return await picklist(req, user, admin);
    if (path === "/api/events") {
      if (req.method === "GET") return json(await getEvents());
      if (req.method === "POST") {
        if (!admin) return json({ error: "Only admins can change events" }, 403);
        const body = await readBody(req);
        if (!Array.isArray(body.events)) return json({ error: "Nothing to save" }, 400); // never wipe on a garbled request
        const events = cleanEvents(body.events);
        const current = events.some((e) => e.id === body.current) ? body.current : null;
        await configStore().setJSON("events", { events, current });
        return json({ events, current });
      }
    }
    if (path === "/api/notes") {
      if (req.method === "GET") {
        const f      = await configStore().get("force-update", { type: "json" });
        return json({ notes: await allNotes(), force: f?.token ?? "" });
      }
      if (req.method === "POST") return await addNotes(req, user, rec);
      if (req.method === "DELETE") return await deleteNote(req, user, admin);
    }
    if (path === "/api/backup") {
      if (user !== owner) return json({ error: "Only the owner can make or restore backups" }, 403);
      if (req.method === "GET") return json(await makeBackup(user));
      if (req.method === "POST") return await restoreBackup(req);
    }
    if (path === "/api/admin") {
      if (!admin) return json({ error: "Admins only" }, 403);
      if (req.method === "GET") return await listUsers(user);
      if (req.method === "POST") return await adminAction(req, user, owner);
    }
    return json({ error: "Not found" }, 404);
  }
}

export const config = {
  path: ["/api/notes", "/api/directory", "/api/space-request", "/api/space", "/api/spaces", "/api/matches", "/api/picklist", "/api/signup", "/api/login", "/api/me", "/api/admin", "/api/schedule", "/api/events", "/api/myschedule", "/api/push", "/api/team", "/api/account", "/api/backup", "/api/agree", "/api/resetpw"],
  method: ["GET", "POST", "DELETE"],
};
