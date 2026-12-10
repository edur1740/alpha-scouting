import type { Config, Context } from "@netlify/functions";
import { getStore } from "@netlify/blobs";
import { createHash, createHmac, createPrivateKey, generateKeyPairSync, randomBytes, scryptSync, sign as cryptoSign, timingSafeEqual } from "node:crypto";

const notesStore = () => getStore({ name: "scout-notes", consistency: "strong" });
const usersStore = () => getStore({ name: "scout-users", consistency: "strong" });
const configStore = () => getStore({ name: "scout-config", consistency: "strong" });
const pushStore = () => getStore({ name: "push-subs", consistency: "strong" });
const limitStore = () => getStore({ name: "rate-limits", consistency: "strong" });

/* ---------- rate limiting: slow down password and team-code guessing ---------- */
const WINDOW_MS = 15 * 60 * 1000;
// Wrong tries allowed per 15 minutes. The tight per-account limit only applies to the
// network doing the guessing, so a prankster can't lock a real scout out of their account.
const LIMITS = { userNet: 5, user: 30, ip: 60, code: 5, newAccounts: 15 }; // ip is high because a whole team often shares one Wi-Fi
const limitKey = (kind: string, id: string) => `${kind}-${createHash("sha256").update(id).digest("hex").slice(0, 32)}`;
const clientId = (req: Request, context: Context) =>
  (context as any)?.ip || req.headers.get("x-nf-client-connection-ip") || req.headers.get("x-forwarded-for")?.split(",")[0].trim() || "unknown";
// Each try is its own blob (<key>/<time>-<random>) and is written BEFORE the check, so tries sent
// at the same moment all count each other. (Read-then-add let a burst of parallel guesses slip past.)
type Try = { blob: string };
async function tryOnce(key: string, max: number): Promise<{ wait: number; t: Try }> {
  const s = limitStore();
  const blob = `${key}/${Date.now()}-${randomBytes(4).toString("hex")}`;
  await s.set(blob, "1");
  const now = Date.now();
  const times: number[] = [];
  for (const { key: k } of (await s.list({ prefix: key + "/" })).blobs) {
    const ts = parseInt(k.slice(key.length + 1));
    if (now - ts < WINDOW_MS) times.push(ts);
    else s.delete(k).catch(() => {}); // older than the window: tidy up
  }
  if (times.length <= max) return { wait: 0, t: { blob } };
  await s.delete(blob); // a blocked try doesn't count against anyone
  return { wait: Math.max(1, Math.ceil((Math.min(...times) + WINDOW_MS - now) / 60000)), t: { blob } };
}
const forget = (t: Try) => limitStore().delete(t.blob);
async function clearTries(key: string) {
  const s = limitStore();
  for (const { key: k } of (await s.list({ prefix: key + "/" })).blobs) await s.delete(k);
}
const tooMany = (mins: number) =>
  json({ error: `Too many wrong tries. Wait ${mins} minute${mins === 1 ? "" : "s"} and try again.` }, 429);

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
    },
  });

const clip = (v: unknown, n: number) => String(v ?? "").slice(0, n);
// A request body that isn't a JSON object (null, a number, an array) is treated as empty.
const obj = (v: any): any => (v && typeof v === "object" && !Array.isArray(v) ? v : {});
const readBody = async (req: Request) => obj(await req.json().catch(() => null));
// Read, change and write one blob without losing someone else's write made in between:
// the write only lands if the blob hasn't changed since it was read, otherwise it tries again.
// Every password reset is logged so the team's owner always knows about it.
async function logReset(by, user, name, kind) {
  await updateJSON(configStore(), "resets", (cur) => ({
    list: [{ by, user, name: String(name || user).slice(0, 20), kind, at: new Date().toISOString() }, ...(Array.isArray(cur?.list) ? cur.list : [])].slice(0, 30),
  })).catch((e) => console.error(e));
}
async function recentResets() {
  const r = await configStore().get("resets", { type: "json" });
  return Array.isArray(r?.list) ? r.list.slice(0, 15) : [];
}
async function updateJSON(store: any, key: string, fn: (cur: any) => any) {
  for (let i = 0; i < 8; i++) {
    const got: any = await store.getWithMetadata(key, { type: "json" });
    const next = fn(got?.data ?? null);
    const r: any = await store.setJSON(key, next, got ? { onlyIfMatch: got.etag } : { onlyIfNew: true });
    if (r?.modified !== false) return next;
    await new Promise((res) => setTimeout(res, 15 + Math.random() * 60));
  }
  throw new Error("Too many changes at once");
}
const ID_RE = /^[a-z0-9]{6,40}$/;
const USER_RE = /^[a-z0-9_]{3,20}$/;
const TOKEN_DAYS = 180;

type UserRec = {
  name: string;
  salt: string;
  hash: string;
  created: string;
  admin?: boolean;
  disabled?: boolean;
  tv?: number; // token version: bumping it signs the user out everywhere
  // Only for passwords set by the owner or an admin (never one a scout chose).
  // Shown to the owner so they can hand logins out.
  assigned?: string;
  createdBy?: string;
  // A one-time reset code a lead emailed the person: only its scrambled form, an expiry and a try count.
  reset?: { salt: string; hash: string; exp: number; tries: number };
  mustChange?: boolean; // a lead set this password: the person picks their own at next sign-in
  // Which version of the privacy page this person agreed to, and when.
  privacyOk?: string;
  privacyAt?: string;
};

// Bump this when the privacy page changes in a way people should agree to again.
const PRIVACY_VERSION = "2026-12";

// Usernames listed in the ADMINS environment variable are always admins.
const envAdmins = () =>
  (Netlify.env.get("ADMINS") ?? "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
// The owner is stored in the app so it can be handed to someone else.
// Until it's set, the first name in ADMINS is the owner.
async function getOwner(): Promise<string> {
  const v: any = await configStore().get("owner", { type: "json" });
  if (v?.user && (await usersStore().get(v.user))) return v.user;
  return envAdmins()[0] ?? "";
}
const isAdmin = (user: string, rec: UserRec | null, owner: string) =>
  !!rec && (rec.admin === true || envAdmins().includes(user) || user === owner);

type Settings = { signupsOpen: boolean; scheduleOn: boolean; pickView: boolean; pickVote: boolean; pickMove: boolean };
async function getSettings(): Promise<Settings> {
  const v: any = await configStore().get("settings", { type: "json" });
  return { signupsOpen: v?.signupsOpen !== false, scheduleOn: v?.scheduleOn === true, pickView: v?.pickView === true || v?.pickMove === true, pickVote: v?.pickVote === true, pickMove: v?.pickMove === true };
}
async function saveSettings(patch: Partial<Settings>) {
  await configStore().setJSON("settings", { ...(await getSettings()), ...patch });
}
const signupsOpen = async () => (await getSettings()).signupsOpen;

/* ---------- scouting schedule ---------- */
const SLOTS = ["R1", "R2", "R3", "B1", "B2", "B3"];
type Block = { id: string; from: number; to: number; slots: Record<string, string>; watches: { team: string; scout: string }[]; note: string };

const EV_RE = /^[a-z0-9]{4,40}$/;
const goodId = (v: unknown) => typeof v === "string" && EV_RE.test(v) && v !== "undefined" && v !== "null";
const schedKey = (ev: string) => `schedule-${goodId(ev) ? ev : "none"}`;
async function getSchedule(ev: string): Promise<Block[]> {
  const v: any = await configStore().get(schedKey(ev), { type: "json" });
  return Array.isArray(v?.blocks) ? v.blocks : [];
}

/* ---------- events ---------- */
type Ev = { id: string; name: string; start: string; end: string; location: string; teams: string[]; tba?: string };
// The Blue Alliance event code, e.g. 2026ohcl (year + event).
const TBA_RE = /^\d{4}[a-z][a-z0-9]{1,15}$/;
async function getEvents(): Promise<{ events: Ev[]; current: string | null }> {
  const v: any = await configStore().get("events", { type: "json" });
  return { events: Array.isArray(v?.events) ? v.events : [], current: v?.current ?? null };
}
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
function cleanEvents(input: unknown): Ev[] {
  if (!Array.isArray(input)) return [];
  return input.slice(0, 100).map((e: any) => ({
    id: goodId(e?.id) ? e.id : randomBytes(6).toString("hex"),
    name: clip(e?.name, 80).trim(),
    start: DATE_RE.test(e?.start) ? e.start : "",
    end: DATE_RE.test(e?.end) ? e.end : "",
    location: clip(e?.location, 80).trim(),
    teams: [...new Set((Array.isArray(e?.teams) ? e.teams : []).slice(0, 120).map((t: unknown) => clip(t, 6).replace(/\D/g, "")).filter(Boolean))] as string[],
    tba: TBA_RE.test(clip(e?.tba, 24).trim().toLowerCase()) ? clip(e?.tba, 24).trim().toLowerCase() : "",
  })).filter((e) => e.name);
}

/* ---------- match schedule from The Blue Alliance ----------
   Needs a free TBA read key in the TBA_KEY environment variable.
   Each event's matches are kept in Blobs and fetched again at most every few minutes,
   so a whole team of phones only causes one request to TBA. */
type Match = { n: number; red: string[]; blue: string[]; time: number | null; rs: number | null; bs: number | null };
type MatchCache = { tba: string; fetched: string | null; matches: Match[]; error: string; tried?: string };
const matchKey = (ev: string) => `matches-${goodId(ev) ? ev : "none"}`;
const FRESH_MS = 3 * 60 * 1000;
const teamNum = (k: unknown) => clip(k, 12).replace(/\D/g, "").slice(0, 6);
async function readMatches(ev: string): Promise<MatchCache | null> {
  return (await configStore().get(matchKey(ev), { type: "json" })) as MatchCache | null;
}
async function tba(path: string) {
  const key = Netlify.env.get("TBA_KEY");
  if (!key) throw Object.assign(new Error("no key"), { nokey: true });
  const r = await fetch("https://www.thebluealliance.com/api/v3" + path, { headers: { "X-TBA-Auth-Key": key }, signal: AbortSignal.timeout(8000) });
  if (r.status === 404) return null;
  if (!r.ok) throw new Error("TBA " + r.status);
  return r.json();
}
async function getMatches(ev: string, force = false): Promise<MatchCache> {
  const e = (await getEvents()).events.find((x) => x.id === ev);
  if (!e?.tba) return { tba: "", fetched: null, matches: [], error: "" };
  const cached = await readMatches(ev);
  const have = cached && cached.tba === e.tba ? cached : null;
  const age = have?.fetched ? Date.now() - Date.parse(have.fetched) : Infinity;
  if (have && age < (force ? 20_000 : FRESH_MS)) return have; // a refresh tap still waits 20 seconds between real fetches
  // After a failed fetch, wait a minute before asking TBA again, so phones don't each wait on a site that's down.
  if (have?.tried && Date.now() - Date.parse(have.tried) < 60_000) return have;
  try {
    const [raw, keys] = await Promise.all([tba(`/event/${e.tba}/matches/simple`), tba(`/event/${e.tba}/teams/keys`)]);
    if (raw === null) {
      const out: MatchCache = { tba: e.tba, fetched: have?.fetched ?? null, matches: have?.matches ?? [], error: "The Blue Alliance doesn't know that event code. Check it on the event's Edit page.", tried: new Date().toISOString() };
      await configStore().setJSON(matchKey(ev), out);
      return out;
    }
    if (!Array.isArray(raw)) throw new Error("TBA sent something that isn't a match list");
    const matches: Match[] = raw
      .filter((m: any) => m?.comp_level === "qm" && Number(m.match_number) > 0)
      .map((m: any) => {
        m = obj(m);
        const side = (c: string) => (Array.isArray(m.alliances?.[c]?.team_keys) ? m.alliances[c].team_keys : []).slice(0, 3).map(teamNum);
        const score = (c: string) => (typeof m.alliances?.[c]?.score === "number" && m.alliances[c].score >= 0 ? m.alliances[c].score : null);
        const t = m.actual_time ?? m.predicted_time ?? m.time;
        return { n: Math.min(999, Number(m.match_number)), red: side("red"), blue: side("blue"), time: typeof t === "number" ? t : null, rs: score("red"), bs: score("blue") };
      })
      .sort((a: Match, b: Match) => a.n - b.n)
      .slice(0, 400);
    const out: MatchCache = { tba: e.tba, fetched: new Date().toISOString(), matches, error: "" };
    await configStore().setJSON(matchKey(ev), out);
    // Add any teams TBA lists to the event, so the Teams and Picklist pages are complete.
    const found = new Set<string>(e.teams);
    (Array.isArray(keys) ? keys : []).forEach((k: unknown) => teamNum(k) && found.add(teamNum(k)));
    matches.forEach((m) => [...m.red, ...m.blue].forEach((t) => t && found.add(t)));
    if (found.size > e.teams.length) {
      await updateJSON(configStore(), "events", (cur) => ({
        events: (Array.isArray(cur?.events) ? cur.events : []).map((x: Ev) => (x.id === ev ? { ...x, teams: [...new Set([...x.teams, ...found])].slice(0, 120) } : x)),
        current: cur?.current ?? null,
      }));
    }
    return out;
  } catch (err: any) {
    if (!err?.nokey) console.error("TBA fetch failed", err);
    const out: MatchCache = {
      tba: e.tba, fetched: have?.fetched ?? null, matches: have?.matches ?? [],
      error: err?.nokey ? "Match schedules aren't set up yet. The owner needs to add a TBA_KEY in Netlify." : "Couldn't reach The Blue Alliance. Showing the last copy we have.",
    };
    if (!err?.nokey) { out.tried = new Date().toISOString(); await configStore().setJSON(matchKey(ev), out).catch(() => {}); }
    return out;
  }
}

/* ---------- picklist (one per event) ----------
   Admins rank teams. Switches let scouts see the list, vote on teams, and move teams on the list
   (moving turns seeing on). A move is applied to the list as it is now, so two people moving
   different teams at once don't undo each other.
   Each scout's votes are their own blob, so two scouts voting at once never overwrite each other. */
const pickKey = (ev: string) => `picklist-${goodId(ev) ? ev : "none"}`;
const voteKey = (ev: string, user: string) => `votes-${goodId(ev) ? ev : "none"}-${user}`;
const cleanOrder = (v: unknown) =>
  [...new Set((Array.isArray(v) ? v : []).slice(0, 150).map((t) => clip(t, 6).replace(/\D/g, "")).filter(Boolean))] as string[];
const cleanVotes = (v: any) => {
  const out: Record<string, number> = {};
  for (const [t, x] of Object.entries(v && typeof v === "object" ? v : {}).slice(0, 400)) {
    const team = clip(t, 6).replace(/\D/g, "");
    if (team && (x === 1 || x === -1)) out[team] = x;
  }
  return out;
};
async function allVotes(ev: string) {
  const s = configStore();
  const pre = `votes-${ev}-`;
  const { blobs } = await s.list({ prefix: pre });
  const out: Record<string, Record<string, number>> = {};
  await Promise.all(blobs.filter(({ key }) => key.startsWith(pre)).map(async ({ key }) => {
    const u = key.slice(pre.length);
    if (USER_RE.test(u)) out[u] = cleanVotes(await s.get(key, { type: "json" }));
  }));
  return out;
}
// When an account is deleted: its votes go, it comes off every schedule, and notes it leaves behind
// keep the scout's name but no longer belong to the username (so a new account with that name can't delete them).
async function forgetUser(user: string) {
  await deleteVotesOf(user);
  const { events } = await getEvents();
  for (const ev of [...events.map((e) => e.id), "none"]) {
    if (!(await getSchedule(ev)).length) continue;
    await updateJSON(configStore(), schedKey(ev), (cur) => {
      const blocks = (Array.isArray(cur?.blocks) ? cur.blocks : []).map((b: Block) => ({
        ...b,
        slots: Object.fromEntries(Object.entries(b.slots || {}).filter(([, u]) => u !== user)),
        watches: (b.watches || []).filter((w) => w.scout !== user),
      })).filter((b: Block) => Object.keys(b.slots).length || b.watches.length || b.note);
      return { ...(cur || {}), blocks };
    });
  }
  const ns = notesStore();
  for (const n of await allNotes()) if (n.author === user) { const { id, ...rest } = n; await ns.setJSON(id, { ...rest, author: "" }); }
}
async function deleteVotesOf(user: string) {
  const s = configStore();
  const { blobs } = await s.list({ prefix: "votes-" });
  for (const { key } of blobs) if (key.startsWith("votes-") && key.endsWith(`-${user}`) && key.slice(6).split("-").slice(1).join("-") === user) await s.delete(key);
}
async function userNames() {
  const s = usersStore();
  const names: Record<string, string> = {};
  await Promise.all((await s.list()).blobs.map(async ({ key }) => {
    const r = (await s.get(key, { type: "json" })) as UserRec | null;
    if (r) names[key] = r.name || key;
  }));
  return names;
}
async function picklist(req: Request, user: string, admin: boolean) {
  const ev = new URL(req.url).searchParams.get("event") || "";
  if (!goodId(ev)) return json({ error: "Pick an event" }, 400);
  if (!(await getEvents()).events.some((e) => e.id === ev)) return json({ error: "That event doesn't exist" }, 404);
  const { pickView, pickVote, pickMove } = await getSettings();
  const cfg = configStore();
  if (req.method === "GET") {
    const mine = cleanVotes(await cfg.get(voteKey(ev, user), { type: "json" }));
    if (!admin && !pickView) return json({ view: false, vote: pickVote, move: false, order: [], mine });
    const pl: any = await cfg.get(pickKey(ev), { type: "json" });
    const out: any = { view: pickView, vote: pickVote, move: pickMove, order: cleanOrder(pl?.order), updated: pl?.updated ?? null, mine };
    if (admin) {
      // Who voted which way on each team, for admins only.
      const votes = await allVotes(ev), names = await userNames();
      const tally: Record<string, { up: string[]; down: string[] }> = {};
      for (const [u, vs] of Object.entries(votes))
        for (const [t, v] of Object.entries(vs)) {
          const row = tally[t] || (tally[t] = { up: [], down: [] });
          (v === 1 ? row.up : row.down).push(names[u] || u);
        }
      out.tally = tally;
    }
    return json(out);
  }
  const body: any = await readBody(req);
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
    const patch: Partial<Settings> = {};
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

function cleanBlocks(input: unknown): Block[] {
  if (!Array.isArray(input)) return [];
  return input.slice(0, 400).map((b0: any) => {
    const b = obj(b0);
    const from = Math.max(0, Math.min(999, parseInt(b?.from) || 0));
    const to = Math.max(from, Math.min(999, parseInt(b?.to) || from));
    const slots: Record<string, string> = {};
    for (const s of SLOTS) {
      const u = clip(b?.slots?.[s], 20).toLowerCase();
      if (USER_RE.test(u)) slots[s] = u;
    }
    const watches = (Array.isArray(b?.watches) ? b.watches : []).slice(0, 12)
      .map((w: any) => ({ team: clip(w?.team, 6).replace(/\D/g, ""), scout: clip(w?.scout, 20).toLowerCase() }))
      .filter((w: any) => w.team && USER_RE.test(w.scout));
    const id = goodId(b?.id) ? b.id : randomBytes(6).toString("hex");
    return { id, from, to, slots, watches, note: clip(b?.note, 200) };
  }).filter((b) => b.from > 0).sort((a, b) => a.from - b.from);
}
// Apply per-spot changes ({n: match, k: "R1".."B3", u: username or "" to clear}) to the stored blocks.
// A change inside an old range block splits it, so the rest of the range keeps its scouts.
function applyChanges(blocks: Block[], changes: unknown): Block[] {
  let out: Block[] = blocks.map((b) => ({ ...b, slots: { ...b.slots }, watches: [...(b.watches || [])] }));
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
      const piece = (from: number, to: number, id: string) => ({ ...b, id, from, to, slots: { ...b.slots }, watches: [...b.watches] });
      const parts = [];
      if (n > b.from) parts.push(piece(b.from, n - 1, b.id));
      parts.push(piece(n, n, "match" + n));
      if (n < b.to) parts.push(piece(n + 1, b.to, randomBytes(6).toString("hex")));
      out.splice(i, 1, ...parts);
    }
    const one = out.find((x) => x.from === n && x.to === n)!;
    if (u) one.slots[k] = u;
    else delete one.slots[k];
  }
  out = out.filter((b) => Object.keys(b.slots).length || b.watches.length || b.note);
  return cleanBlocks(out);
}
async function scheduleView(admin: boolean, ev: string) {
  const { scheduleOn } = await getSettings();
  if (!scheduleOn && !admin) return json({ on: false, blocks: [], names: {} });
  const blocks = await getSchedule(ev);
  const s = usersStore();
  const { blobs } = await s.list();
  const names: Record<string, string> = {};
  await Promise.all(blobs.map(async ({ key }) => {
    const r = (await s.get(key, { type: "json" })) as UserRec | null;
    if (r && !r.disabled) names[key] = r.name || key;
  }));
  return json({ on: scheduleOn, event: ev, blocks, names });
}

// Signing secret is created once and kept in Blobs, so no extra setup is needed.
async function secret(): Promise<string> {
  const s = configStore();
  const existing = await s.get("signing-secret");
  if (existing) return existing;
  await s.set("signing-secret", randomBytes(32).toString("hex"), { onlyIfNew: true });
  return (await s.get("signing-secret")) as string;
}

const sign = (data: string, key: string) => createHmac("sha256", key).update(data).digest("base64url");
const getUser = async (user: string) => (await usersStore().get(user, { type: "json" })) as UserRec | null;
const putUser = (user: string, rec: UserRec) => usersStore().setJSON(user, rec);

async function makeToken(user: string, tv: number) {
  const exp = Date.now() + TOKEN_DAYS * 864e5;
  const data = `${user}.${tv}.${exp}`;
  return `${data}.${sign(data, await secret())}`;
}

async function readToken(req: Request): Promise<{ user: string; rec: UserRec } | null> {
  const h = req.headers.get("authorization") ?? "";
  const parts = (h.startsWith("Bearer ") ? h.slice(7) : "").split(".");
  if (parts.length !== 4) return null;
  const [user, tv, exp, sig] = parts;
  if (!USER_RE.test(user) || !(Number(exp) > Date.now())) return null;
  const good = sign(`${user}.${tv}.${exp}`, await secret());
  const a = Buffer.from(sig), b = Buffer.from(good);
  if (a.length !== b.length || !timingSafeEqual(a, b)) return null;
  const rec = await getUser(user);
  if (!rec || rec.disabled || String(rec.tv ?? 0) !== tv) return null;
  return { user, rec };
}

const hashPw = (pw: string, salt: string) => scryptSync(pw, salt, 32).toString("hex");
const setPw = (rec: UserRec, pw: string) => {
  rec.salt = randomBytes(16).toString("hex");
  rec.hash = hashPw(pw, rec.salt);
};

/* ---------- phone alerts (Web Push, no payload) ---------- */
// VAPID keys are made once and kept in Blobs, so no setup is needed.
async function getVapid(): Promise<{ pub: string; jwk: any }> {
  const s = configStore();
  let v: any = await s.get("vapid", { type: "json" });
  if (!v) {
    const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const pj: any = publicKey.export({ format: "jwk" });
    const pub = Buffer.concat([Buffer.from([4]), Buffer.from(pj.x, "base64url"), Buffer.from(pj.y, "base64url")]).toString("base64url");
    await s.setJSON("vapid", { pub, jwk: privateKey.export({ format: "jwk" }) }, { onlyIfNew: true });
    v = await s.get("vapid", { type: "json" });
  }
  return v;
}
async function sendPush(endpoint: string): Promise<number> {
  const { pub, jwk } = await getVapid();
  const enc = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const unsigned = `${enc({ typ: "JWT", alg: "ES256" })}.${enc({ aud: new URL(endpoint).origin, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: "https://rock-scout-notes.netlify.app" })}`;
  const sig = cryptoSign("sha256", Buffer.from(unsigned), { key: createPrivateKey({ key: jwk, format: "jwk" }), dsaEncoding: "ieee-p1363" }).toString("base64url");
  const r = await fetch(endpoint, {
    method: "POST",
    headers: { TTL: "86400", Urgency: "high", Authorization: `vapid t=${unsigned}.${sig}, k=${pub}`, "Content-Length": "0" },
  });
  return r.status;
}
const subKey = (endpoint: string) => createHash("sha256").update(endpoint).digest("hex").slice(0, 40);
async function pushTo(filter: (user: string) => Promise<boolean>) {
  const s = pushStore();
  const { blobs } = await s.list();
  let sent = 0;
  await Promise.all(blobs.map(async ({ key }) => {
    const sub: any = await s.get(key, { type: "json" });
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
    const r = (await s.get(key, { type: "json" })) as UserRec | null;
    return r ? { user: key, name: r.name || key, created: r.created, self: !r.assigned && !r.createdBy } : null;
  }));
  return (all.filter(Boolean) as any[]).sort((a, b) => String(b.created).localeCompare(String(a.created))).slice(0, 10);
}

async function signup(req: Request, context: Context) {
  const body = await readBody(req);
  const code = Netlify.env.get("TEAM_CODE");
  if (!(await signupsOpen())) return json({ error: "Sign-up is closed. Ask your scouting lead for a login." }, 403);
  const codeTry = await tryOnce(limitKey("code", clientId(req, context)), LIMITS.code);
  if (codeTry.wait) return tooMany(codeTry.wait);
  if (!code || clip(body.code, 100).trim().toLowerCase() !== code.toLowerCase()) return json({ error: "Wrong team code" }, 401); // the try stays counted
  if (body.agree !== true) return json({ error: "Read the privacy page and tick the box to agree first." }, 400);
  await forget(codeTry.t);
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
  const rec: UserRec = { name, salt: "", hash: "", created: now, tv: 0, privacyOk: PRIVACY_VERSION, privacyAt: now };
  setPw(rec, pw);
  const { modified } = await usersStore().setJSON(user, rec, { onlyIfNew: true });
  if (!modified) {
    await forget(newTry.t);
    return json({ error: "That username is taken" }, 409);
  }
  const owner = await getOwner();
  const alert = notifyAdminsOfJoin().catch((e) => console.error(e));
  if (typeof (context as any)?.waitUntil === "function") (context as any).waitUntil(alert);
  else await alert;
  return json({ token: await makeToken(user, 0), user, name, admin: isAdmin(user, rec, owner), owner: user === owner });
}

// Someone uses a reset code a lead emailed them, and picks their own new password.
async function resetPw(req: Request, context: Context) {
  const body = await readBody(req);
  const t = await tryOnce(limitKey("resetcode", clientId(req, context)), LIMITS.code * 2);
  if (t.wait) return tooMany(t.wait);
  const user = clip(body.username, 20).trim().toLowerCase();
  const code = clip(body.code, 40).toUpperCase().replace(/[^A-Z0-9]/g, "");
  const pw = clip(body.password, 200);
  const bad = () => json({ error: "That username and reset code don't match, or the code ran out. Ask your scouting lead for a new one." }, 400);
  if (pw.length < 8) { await forget(t.t); return json({ error: "New password needs at least 8 characters" }, 400); }
  const rec = USER_RE.test(user) ? await getUser(user) : null;
  if (!rec || !rec.reset) return bad();
  if (Date.now() > rec.reset.exp || (rec.reset.tries || 0) >= 5) { delete rec.reset; await putUser(user, rec); return bad(); }
  const a = Buffer.from(hashPw(code, rec.reset.salt), "hex"), b = Buffer.from(rec.reset.hash, "hex");
  if (a.length !== b.length || !timingSafeEqual(a, b)) { rec.reset.tries = (rec.reset.tries || 0) + 1; await putUser(user, rec); return bad(); }
  if (rec.disabled) return json({ error: "This account is turned off. Ask your scouting lead." }, 403);
  setPw(rec, pw); delete rec.assigned; delete rec.mustChange; delete rec.reset; rec.tv = (rec.tv ?? 0) + 1; await putUser(user, rec); await logReset(user, user, rec.name, "used"); // old logins are signed out
  await forget(t.t);
  const owner = await getOwner();
  return json({ token: await makeToken(user, rec.tv), user, name: rec.name || user, admin: isAdmin(user, rec, owner), owner: user === owner });
}

async function login(req: Request, context: Context) {
  const body = await readBody(req);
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
  const a = Buffer.from(hashPw(pw, rec.salt), "hex"), b = Buffer.from(rec.hash, "hex");
  if (a.length !== b.length || !timingSafeEqual(a, b)) return fail();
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
      return v ? { id: b.key, ...(v as object) } : null;
    }),
  );
  return notes.filter(Boolean) as any[];
}

async function addNotes(req: Request, user: string, rec: UserRec) {
  const body = await req.json().catch(() => null);
  const list = (Array.isArray(body?.notes) ? body.notes.slice(0, 12) : []).filter((n: any) => n && typeof n === "object");
  if (!list.length) return json({ error: "Nothing to save" }, 400);
  const s = notesStore();
  const evs = await getEvents();
  const currentEv = evs.current;
  // A note saved offline keeps the event and time it was written, if they make sense.
  const evOk = (e: unknown) => typeof e === "string" && (e === "" || evs.events.some((x) => x.id === e));
  const atOk = (t: unknown) => typeof t === "string" && Date.parse(t) > Date.now() - 30 * 864e5 && Date.parse(t) < Date.now() + 5 * 60e3;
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
      tags: Array.isArray(n.tags) ? n.tags.slice(0, 12).map((t: unknown) => clip(t, 40)) : [],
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
const ISO = (v: unknown) => (typeof v === "string" && !isNaN(Date.parse(v)) ? new Date(v).toISOString() : new Date().toISOString());
async function inChunks<T>(items: T[], fn: (x: T) => Promise<unknown>, size = 25) {
  for (let i = 0; i < items.length; i += size) await Promise.all(items.slice(i, i + size).map(fn));
}

async function makeBackup(by: string) {
  const us = usersStore();
  const users: any[] = [];
  await inChunks((await us.list()).blobs, async ({ key }) => {
    const r = (await us.get(key, { type: "json" })) as UserRec | null;
    if (!r) return;
    users.push({ user: key, name: r.name, salt: r.salt, hash: r.hash, created: r.created, admin: !!r.admin, disabled: !!r.disabled, createdBy: r.createdBy });
  });
  const ev = await getEvents();
  const schedules: Record<string, Block[]> = {};
  for (const e of ev.events) { const b = await getSchedule(e.id); if (b.length) schedules[e.id] = b; }
  const none = await getSchedule("none");
  if (none.length) schedules.none = none;
  const picklists: Record<string, string[]> = {};
  const votes: Record<string, Record<string, Record<string, number>>> = {};
  for (const e of ev.events) {
    const pl: any = await configStore().get(pickKey(e.id), { type: "json" });
    if (pl?.order?.length) picklists[e.id] = cleanOrder(pl.order);
    const v = await allVotes(e.id);
    if (Object.keys(v).length) votes[e.id] = v;
  }
  return {
    app: "rock-scout-notes", version: 1, made: new Date().toISOString(), by,
    notes: await allNotes(), events: ev, schedules, picklists, votes, settings: await getSettings(), users,
  };
}

async function restoreBackup(req: Request) {
  const b: any = await req.json().catch(() => null);
  if (!b || typeof b !== "object" || b.app !== "rock-scout-notes" || b.version !== 1)
    return json({ error: "That file isn't a Scout Notes backup." }, 400);
  const added = { notes: 0, accounts: 0, events: 0, schedules: 0 };

  // Notes: put back any that are missing, exactly as they were.
  const ns = notesStore();
  const notes = (Array.isArray(b.notes) ? b.notes : []).slice(0, 20000);
  await inChunks(notes, async (n: any) => {
    const id = clip(n?.id, 40).toLowerCase();
    const team = clip(n?.team, 6).replace(/\D/g, "");
    if (!ID_RE.test(id) || !team) return;
    const author = clip(n.author, 20).toLowerCase();
    const note = {
      team, match: clip(n.match, 10), author: USER_RE.test(author) ? author : "",
      scout: clip(n.scout, 40), tags: Array.isArray(n.tags) ? n.tags.slice(0, 12).map((t: unknown) => clip(t, 40)) : [],
      text: clip(n.text, 2000), event: goodId(n.event) ? n.event : "", at: ISO(n.at),
    };
    const { modified } = await ns.setJSON(id, note, { onlyIfNew: true });
    if (modified) added.notes++;
  });

  // Accounts: put back any that were deleted. Existing accounts are left alone.
  await inChunks((Array.isArray(b.users) ? b.users : []).slice(0, 2000), async (u: any) => {
    const user = clip(u?.user, 20).toLowerCase();
    if (!USER_RE.test(user) || !HEX_RE.test(String(u.salt)) || !HEX_RE.test(String(u.hash))) return;
    const rec: UserRec = {
      name: clip(u.name, 20).trim() || user, salt: u.salt, hash: u.hash, created: ISO(u.created),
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
  const restored = cleanEvents(b.events?.events).filter((e) => !have.has(e.id) && b.events.events.some((x: any) => x?.id === e.id));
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
    for (const [u, vs] of Object.entries(byUser as object).slice(0, 2000)) {
      const v = cleanVotes(vs);
      if (USER_RE.test(u) && Object.keys(v).length) await configStore().setJSON(voteKey(ev, u), v, { onlyIfNew: true });
    }
  }

  const parts = [`${added.notes} note${added.notes === 1 ? "" : "s"}`, `${added.accounts} account${added.accounts === 1 ? "" : "s"}`,
    `${added.events} event${added.events === 1 ? "" : "s"}`, `${added.schedules} schedule${added.schedules === 1 ? "" : "s"}`];
  return json({ ok: true, added, message: `Restored ${parts.join(", ")}. Anything already in the app was left as it is.` });
}

async function deleteNote(req: Request, user: string, admin: boolean) {
  const id = new URL(req.url).searchParams.get("id") ?? "";
  if (!ID_RE.test(id)) return json({ error: "Bad id" }, 400);
  const s = notesStore();
  const note: any = await s.get(id, { type: "json" });
  if (!note) return json({ ok: true });
  // Scouts delete only their own notes. Notes with no owner (from a deleted account) are for admins.
  if (!admin && note.author !== user) return json({ error: "You can only delete your own notes" }, 403);
  await s.delete(id);
  return json({ ok: true });
}

/* ---------- admin ---------- */
async function listUsers(me: string) {
  const ownerName = await getOwner();
  const owner = me === ownerName;
  const s = usersStore();
  const { blobs } = await s.list();
  const notes = await allNotes();
  const counts: Record<string, number> = {};
  notes.forEach((n) => n.author && (counts[n.author] = (counts[n.author] || 0) + 1));
  const envA = envAdmins();
  const users = await Promise.all(
    blobs.map(async ({ key }) => {
      const r = (await s.get(key, { type: "json" })) as UserRec | null;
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

async function adminAction(req: Request, me: string, owner: string) {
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
    const rec: UserRec = { name, salt: "", hash: "", created: new Date().toISOString(), tv: 0, mustChange: true, createdBy: me };
    setPw(rec, pw);
    const { modified } = await usersStore().setJSON(user, rec, { onlyIfNew: true });
    if (!modified) return json({ error: "That username is taken" }, 409);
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
      const code = [...randomBytes(8)].map((x) => alpha[x % alpha.length]).join("");
      const salt = randomBytes(16).toString("hex");
      rec.reset = { salt, hash: hashPw(code, salt), exp: Date.now() + 48 * 3600e3, tries: 0 };
      await putUser(target, rec);
      await logReset(me, target, rec.name, "code");
      return json({ ok: true, code, user: target, name: rec.name, message: `Reset code made for ${rec.name}. It works once, for 48 hours.` });
    }
    case "reset": {
      const pw = clip(body.password, 200);
      if (pw.length < 8) return json({ error: "New password needs at least 8 characters" }, 400);
      setPw(rec, pw);
      delete rec.assigned;
      rec.mustChange = true;
      rec.tv = (rec.tv ?? 0) + 1;
      await putUser(target, rec);
      await logReset(me, target, rec.name, "reset");
      return json({ ok: true, password: pw, message: `${rec.name}'s password is now ${pw}. Give it to them now: it won't be shown again. They've been signed out and will pick their own password when they sign in.` });
    }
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

export default async (req: Request, context: Context) => {
  const path = new URL(req.url).pathname;
  try {
    if (path === "/api/signup" && req.method === "POST") return await signup(req, context);
    if (path === "/api/login" && req.method === "POST") return await login(req, context);
    if (path === "/api/resetpw" && req.method === "POST") return await resetPw(req, context);

    const who = await readToken(req);
    if (!who) return json({ error: "Please sign in" }, 401);
    const { user, rec } = who;
    const owner = await getOwner();
    const admin = isAdmin(user, rec, owner);

    if (path === "/api/me") {
      const st = await getSettings();
      return json({ user, name: rec.name || user, admin, owner: user === owner, scheduleOn: st.scheduleOn, pickView: st.pickView, pickVote: st.pickVote, pickMove: st.pickMove, joins: admin ? await recentJoins() : [], resets: user === owner ? await recentResets() : [], privacyOk: rec.privacyOk === PRIVACY_VERSION, mustChange: !!rec.mustChange || !!rec.assigned });
    }
    if (path === "/api/agree" && req.method === "POST") {
      // Someone who already had an account agrees to the current privacy page.
      const body: any = await readBody(req);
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
      const body: any = await readBody(req);
      if (body.action === "setpw") {
        // Pick your own password. Right after a lead set one, no current password is needed.
        const np = clip(body.newPassword, 200);
        if (np.length < 8) return json({ error: "Your new password needs at least 8 characters." }, 400);
        const fresh = await getUser(user);
        if (!fresh) return json({ error: "Please sign in" }, 401);
        if (!fresh.mustChange && !fresh.assigned) {
          if (!((() => { const a = Buffer.from(hashPw(clip(body.password, 200), fresh.salt), "hex"), b = Buffer.from(fresh.hash, "hex"); return a.length === b.length && timingSafeEqual(a, b); })())) return json({ error: "Your current password isn't right." }, 401);
        }
        { const a = Buffer.from(hashPw(np, fresh.salt), "hex"), b = Buffer.from(fresh.hash, "hex");
          if (a.length === b.length && timingSafeEqual(a, b)) return json({ error: "Pick a new password, not the one you were given." }, 400); }
        setPw(fresh, np);
        delete fresh.assigned; delete fresh.mustChange; fresh.tv = (fresh.tv ?? 0) + 1; // signs out other devices
        await usersStore().setJSON(user, fresh);
        return json({ ok: true, token: await makeToken(user, fresh.tv), message: "Your new password is saved." });
      }
      if (body.action !== "delete") return json({ error: "Unknown action" }, 400);
      if (user === owner) return json({ error: "You're the owner. Give ownership to someone else on the Accounts tab first." }, 400);
      const userNetKey = limitKey("usernet", `${user}|${clientId(req, context)}`);
      const delTry = await tryOnce(userNetKey, LIMITS.userNet);
      if (delTry.wait) return tooMany(delTry.wait);
      const a = Buffer.from(hashPw(clip(body.password, 200), rec.salt), "hex"), b = Buffer.from(rec.hash, "hex");
      if (a.length !== b.length || !timingSafeEqual(a, b)) return json({ error: "That password isn't right." }, 401);
      await forget(delTry.t);
      let removed = 0;
      if (body.withNotes === true) {
        for (const n of await allNotes()) if (n.author === user) { await notesStore().delete(n.id); removed++; }
      }
      const ps = pushStore();
      for (const { key } of (await ps.list()).blobs) { const s: any = await ps.get(key, { type: "json" }); if (s?.user === user) await ps.delete(key); }
      await forgetUser(user);
      await usersStore().delete(user);
      return json({ ok: true, removed });
    }
    if (path === "/api/team") {
      // Everyone signed in can see the crew: names, roles, join dates, note counts. No passwords or usernames.
      const s = usersStore();
      const { blobs } = await s.list();
      const counts: Record<string, number> = {};
      (await allNotes()).forEach((n: any) => n.author && (counts[n.author] = (counts[n.author] || 0) + 1));
      const members = (await Promise.all(blobs.map(async ({ key }) => {
        const r = (await s.get(key, { type: "json" })) as UserRec | null;
        if (!r || r.disabled) return null;
        return { name: r.name || key, role: key === owner ? "owner" : isAdmin(key, r, owner) ? "admin" : "scout", joined: r.created, notes: counts[key] || 0, me: key === user };
      }))).filter(Boolean);
      return json({ members });
    }
    if (path === "/api/push") {
      if (!admin) return json({ error: "Join alerts are for admins" }, 403);
      const body: any = req.method === "POST" ? await readBody(req) : {};
      if (req.method === "GET") {
        const { blobs } = await pushStore().list();
        let mine = 0;
        for (const { key } of blobs) { const s: any = await pushStore().get(key, { type: "json" }); if (s?.user === user) mine++; }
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
        const teamAt = (n: number, slot: string) => {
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
      const force = admin && url.searchParams.get("refresh") === "1";
      return json(await getMatches(ev, force));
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
        const f: any = await configStore().get("force-update", { type: "json" });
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
  } catch (e) {
    console.error(e);
    return json({ error: "Server error" }, 500);
  }
};

export const config: Config = {
  path: ["/api/notes", "/api/matches", "/api/picklist", "/api/signup", "/api/login", "/api/me", "/api/admin", "/api/schedule", "/api/events", "/api/myschedule", "/api/push", "/api/team", "/api/account", "/api/backup", "/api/agree", "/api/resetpw"],
  method: ["GET", "POST", "DELETE"],
};
