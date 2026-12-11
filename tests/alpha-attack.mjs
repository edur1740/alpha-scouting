// Outside-attacker tests for Alpha Scouting (many teams, each in its own team space).
// Run with: sh tests/run-alpha.sh
globalThis.Netlify = { env: { get: (k) => ({ ADMINS: "evan", TEAM_CODE: "", TBA_KEY: "test-key" })[k] } };
let tbaCalls = 0;
globalThis.fetch = async (url, o) => {
  tbaCalls++;
  if (!String(url).startsWith("https://www.thebluealliance.com/api/v3/event/2026ohcl")) return new Response("", { status: 404 });
  if (o?.headers?.["X-TBA-Auth-Key"] !== "test-key") return new Response("", { status: 401 });
  if (String(url).endsWith("/teams/keys")) return Response.json(["frc144", "frc325", "frc48", "frc1038", "frc2", "frc3", "frc9001"]);
  return Response.json([
    { comp_level: "qm", match_number: 1, alliances: { red: { team_keys: ["frc144", "frc325", "frc48"], score: 50 }, blue: { team_keys: ["frc1038", "frc2", "frc3"], score: 40 } }, time: 1800000000 },
    { comp_level: "qm", match_number: 2, alliances: { red: { team_keys: ["frc2", "frc3", "frc48"], score: -1 }, blue: { team_keys: ["frc144", "frc325", "frc1038"], score: -1 } } },
    { comp_level: "sf", match_number: 1, alliances: { red: { team_keys: ["frc1"] }, blue: { team_keys: ["frc2"] } } },
  ]);
};
const { default: h } = await import("./.alpha-under-test.mjs");
let ipN = 0;
const call = async (m, p, b, tok, ip) => {
  const r = await h(new Request("https://x" + p, { method: m, headers: { "content-type": "application/json", ...(tok ? { authorization: "Bearer " + tok } : {}) }, body: b ? JSON.stringify(b) : undefined }), { ip: ip || `5.5.${(ipN = (ipN + 1) % 250)}.1` });
  return [r.status, await r.json().catch(() => null)];
};
let bad = 0;
const res = (name, blocked, d = "") => { if (!blocked) bad++; console.log(`${blocked ? "BLOCKED ✔" : "GOT IN  ✘"}  ${name}${d ? "  — " + d : ""}`); };
const fine = (name, ok, d = "") => { if (!ok) bad++; console.log(`${ok ? "WORKS   ✔" : "BROKEN  ✘"}  ${name}${d ? "  — " + d : ""}`); };

console.log("=== Setting up a brand-new site ===");
res("a stranger claims the new site first", (await call("POST", "/api/signup", { username: "hacker", password: "Hacker123", agree: true }))[0] === 403);
const [evS, ev] = await call("POST", "/api/signup", { username: "evan", password: "EvanPass1", agree: true });
fine("the site owner (first name in ADMINS) sets it up", evS === 200 && ev.owner === true);
fine("the site owner is the site admin", (await call("GET", "/api/me", null, ev.token))[1].siteAdmin === true);
res("a second no-code sign-up after setup", (await call("POST", "/api/signup", { username: "evan2", password: "EvanPass2", agree: true }))[0] === 401);

const ask = (name, nums, owner, extra = {}) => call("POST", "/api/space-request", { name, teams: nums.map((n) => ({ num: n, name: name + " " + n, bg: "#112233", fg: "#ffffff" })), owner: { username: owner, password: "OwnerPass1" }, contact: { name: "Mentor" }, agree: true, ...extra });
fine("team A asks for a space", (await ask("Alpha Bots", ["1111", "2222"], "aown"))[0] === 200);
fine("team B asks for a space", (await ask("Bravo Bots", ["3333"], "bown"))[0] === 200);
res("someone asks for The R.O.C.K.'s number", (await ask("Fake Rock", ["144"], "fake1"))[0] !== 200);
res("someone asks for team A's waiting number", (await ask("Copy A", ["1111"], "copy1"))[0] !== 200);
res("a number with leading zeros (01111)", (await ask("Copy A2", ["01111"], "copy2"))[0] !== 200);
res("a made-up team number (99999999)", (await ask("Huge", ["99999999"], "huge1"))[0] !== 200);
res("a javascript: website", (await ask("Js Site", ["4444"], "js1", { site: "javascript:alert(1)" }))[0] !== 200);
const [, list0] = await call("GET", "/api/spaces", null, ev.token);
const idOf = (nm) => (list0.spaces.find((x) => x.name === nm) || {}).id;
const A = idOf("Alpha Bots"), B = idOf("Bravo Bots");
res("team A's owner signs in before approval", (await call("POST", "/api/login", { team: "1111", username: "aown", password: "OwnerPass1" }))[0] !== 200);
const [, aTok0] = await call("POST", "/api/login", { team: "", username: "evan", password: "EvanPass1" });
res("a non-site-owner lists team spaces", (await call("GET", "/api/spaces", null, null))[0] === 401);
// two approvals at the same moment
const both = await Promise.all([call("POST", "/api/spaces", { action: "approve", id: A }, ev.token), call("POST", "/api/spaces", { action: "approve", id: A }, ev.token)]);
fine("approving team A twice at once: exactly one wins", both.filter((x) => x[0] === 200).length === 1, both.map((x) => x[0]).join(","));
fine("team B approved", (await call("POST", "/api/spaces", { action: "approve", id: B }, ev.token))[0] === 200);

const [aS, aown] = await call("POST", "/api/login", { team: "1111", username: "aown", password: "OwnerPass1" });
const [bS, bown] = await call("POST", "/api/login", { team: "3333", username: "bown", password: "OwnerPass1" });
fine("team owners sign in with their team number", aS === 200 && bS === 200);
fine("team A's second number works too", (await call("POST", "/api/login", { team: "2222", username: "aown", password: "OwnerPass1" }))[0] === 200);
const codeA = (await call("GET", "/api/space", null, aown.token))[1].code;
const codeB = (await call("GET", "/api/space", null, bown.token))[1].code;
const [, ascout] = await call("POST", "/api/signup", { code: codeA, username: "ascout", password: "ScoutPass1", agree: true });
const [, bscout] = await call("POST", "/api/signup", { code: codeB, username: "bscout", password: "ScoutPass1", agree: true });
fine("scouts join with their team code", !!ascout.token && !!bscout.token);
await call("POST", "/api/notes", { notes: [{ id: "anote00001", team: "254", text: "team A secret" }] }, ascout.token);

console.log("=== Teams can't see each other ===");
const [, bn] = await call("GET", "/api/notes", null, bscout.token);
res("team B reads team A's notes", !JSON.stringify(bn).includes("team A secret"));
res("team B's lead lists team A's accounts", !JSON.stringify((await call("GET", "/api/admin", null, bown.token))[1]).includes("ascout"));
res("team B's owner downloads a backup with team A's data", !JSON.stringify((await call("GET", "/api/backup", null, bown.token))[1]).includes("team A secret"));
const [, abk] = await call("GET", "/api/backup", null, aown.token);
res("restoring team A's backup into team B", (await call("POST", "/api/backup", abk, bown.token))[0] === 400);
res("team B deletes team A's note", ((await call("DELETE", "/api/notes?id=anote00001", null, bown.token)), JSON.stringify((await call("GET", "/api/notes", null, ascout.token))[1]).includes("team A secret")));
res("team B overwrites team A's note id", ((await call("POST", "/api/notes", { notes: [{ id: "anote00001", team: "254", text: "hacked" }] }, bscout.token)), !JSON.stringify((await call("GET", "/api/notes", null, ascout.token))[1]).includes("hacked")));
const tp = bscout.token.split(".");
res("team B's token relabeled as team A", (await call("GET", "/api/notes", null, [A, ...tp.slice(1)].join(".")))[0] === 401);
res("team B's token with team A's username", (await call("GET", "/api/notes", null, [tp[0], "ascout", ...tp.slice(2)].join(".")))[0] === 401);
res("team A's scout signs in to team B", (await call("POST", "/api/login", { team: "3333", username: "ascout", password: "ScoutPass1" }))[0] === 401);
res("public team list shows owner names or contacts", !/aown|bown|Mentor|OwnerPass/.test(JSON.stringify((await call("GET", "/api/directory"))[1])));

console.log("=== Owner powers ===");
for (const [nm, b] of [["approve a team", { action: "approve", id: B }], ["turn off a team", { action: "suspend", id: A }], ["remove a team", { action: "remove", id: A }], ["add a number", { action: "addTeam", id: B, num: "5555", name: "x" }], ["sign in as a team (removed)", { action: "actAs", id: A }]])
  res("team owner: " + nm, (await call("POST", "/api/spaces", b, bown.token))[0] >= 400);
res("site owner signs in as a team (feature removed)", (await call("POST", "/api/spaces", { action: "actAs", id: A }, ev.token))[0] >= 400);
res("scout makes themself admin", (await call("POST", "/api/admin", { action: "promote", user: "bscout" }, bscout.token))[0] === 403);
res("sign-up with extra admin fields", ((await call("POST", "/api/signup", { code: codeB, username: "sneaky", password: "Sneaky123", agree: true, admin: true, owner: true }))[1] || {}).admin !== true);

console.log("=== Taking another team's number ===");
for (const n of ["1111", " 1111", "01111", "1111 "])
  res(`team B changes its number to "${n}"`, (await call("POST", "/api/space", { action: "save", name: "Bravo Bots", teams: [{ num: n, name: "Bravo", bg: "#112233", fg: "#ffffff" }] }, bown.token))[0] >= 400);
res("team B clears its team name", (await call("POST", "/api/space", { action: "save", name: " ", teams: [{ num: "3333", name: "Bravo", bg: "#112233", fg: "#ffffff" }] }, bown.token))[0] === 400);

console.log("=== Passwords ===");
const [crS, cr] = await call("POST", "/api/admin", { action: "create", user: "temp1", password: "TempPass1" }, bown.token);
fine("a lead makes an account (shown once)", crS === 200 && cr.password === "TempPass1");
res("a 7-character password", (await call("POST", "/api/admin", { action: "create", user: "temp2", password: "Short7c" }, bown.token))[0] === 400);
res("the account list shows passwords", !JSON.stringify((await call("GET", "/api/admin", null, bown.token))[1]).includes("TempPass1"));
const [, t1] = await call("POST", "/api/login", { team: "3333", username: "temp1", password: "TempPass1" });
fine("they're asked to pick their own", (await call("GET", "/api/me", null, t1.token))[1].mustChange === true);
res("keeping the password the lead gave them", (await call("POST", "/api/account", { action: "setpw", newPassword: "TempPass1" }, t1.token))[0] === 400);
const [spS, sp] = await call("POST", "/api/account", { action: "setpw", newPassword: "MyOwnPass9" }, t1.token);
fine("picking their own password", spS === 200 && !!sp.token);
res("the old login after a password change", (await call("GET", "/api/notes", null, t1.token))[0] === 401);
const [, rc] = await call("POST", "/api/admin", { action: "resetcode", user: "temp1" }, bown.token);
res("a reset code from team B used on team A", (await call("POST", "/api/resetpw", { team: "1111", username: "temp1", code: rc.code, password: "NewPass99" }))[0] >= 400);
for (let i = 0; i < 5; i++) await call("POST", "/api/resetpw", { team: "3333", username: "temp1", code: "AAAAAAAA", password: "NewPass99" });
res("a reset code after 5 wrong guesses", (await call("POST", "/api/resetpw", { team: "3333", username: "temp1", code: rc.code, password: "NewPass99" }))[0] >=400);

const ors = (await call("GET", "/api/me", null, bown.token))[1].resets || [];
fine("the team's owner sees every password reset", ors.some((r) => r.user === "temp1" && r.kind === "code"));
res("a scout sees the reset list", !((await call("GET", "/api/me", null, bscout.token))[1].resets || []).length);
res("team A's owner sees team B's resets", !JSON.stringify((await call("GET", "/api/me", null, aown.token))[1].resets || []).includes("temp1"));

res("a lead types a new password for someone", (await call("POST", "/api/admin", { action: "reset", user: "temp1", password: "Known1234" }, bown.token))[0] === 400);

console.log("=== Guessing ===");
let st = []; for (let i = 0; i < 7; i++) st.push((await call("POST", "/api/login", { team: "3333", username: "bscout", password: "guess" + i }, null, "6.6.6.6"))[0]);
res("7 password guesses from one network", st.slice(5).every((s) => s === 429), st.join(","));
fine("the real scout still gets in from home", (await call("POST", "/api/login", { team: "3333", username: "bscout", password: "ScoutPass1" }, null, "1.2.3.4"))[0] === 200);
const g = await Promise.all(Array.from({ length: 12 }, (_, i) => call("POST", "/api/login", { team: "3333", username: "bown", password: "par" + i }, null, "7.7.7.7")));
res("12 guesses sent at the same moment", g.filter((x) => x[0] === 401).length <= 5, g.map((x) => x[0]).join(","));
st = []; for (let i = 0; i < 7; i++) st.push((await call("POST", "/api/signup", { code: "WRONG" + i, username: "spy" + i, password: "SpyPass11", agree: true }, null, "8.8.8.8"))[0]);
res("guessing team codes", st.slice(5).every((s) => s === 429), st.join(","));

console.log("=== The Blue Alliance ===");
const evB = { id: "evtba00001", name: "Buckeye", start: "2026-03-01", end: "2026-03-03", location: "", teams: [], tba: "2026ohcl" };
fine("a lead adds an event with a Blue Alliance code", (await call("POST", "/api/events", { events: [evB, { id: "evbad00001", name: "Typo", start: "", end: "", location: "", teams: [], tba: "2026zzzz" }], current: null }, bown.token))[0] === 200);
const [mS, mB] = await call("GET", "/api/matches?event=evtba00001", null, bscout.token);
fine("its qualification schedule fills in by itself", mS === 200 && mB.matches?.length === 2 && mB.matches[0].red.join() === "144,325,48" && mB.matches[0].rs === 50 && mB.matches[1].rs === null, JSON.stringify(mB).slice(0, 120));
fine("its team list fills in too", ((await call("GET", "/api/events", null, bscout.token))[1].events.find((x) => x.id === "evtba00001")?.teams || []).includes("9001"));
const before = tbaCalls; await call("GET", "/api/matches?event=evtba00001", null, bscout.token); await call("GET", "/api/matches?event=evtba00001", null, bown.token);
fine("a whole team of phones doesn't hammer The Blue Alliance", tbaCalls === before);
fine("a wrong event code says so", /doesn't know that event code/.test((await call("GET", "/api/matches?event=evbad00001", null, bscout.token))[1].error || ""));
res("team A sees team B's event", !JSON.stringify((await call("GET", "/api/events", null, aown.token))[1]).includes("Buckeye"));

console.log("=== Turned off and removed teams ===");
await call("POST", "/api/spaces", { action: "suspend", id: A }, ev.token);
await call("POST", "/api/spaces", { action: "suspend", id: A }, ev.token);
res("team A's old login after it's turned off", (await call("GET", "/api/notes", null, ascout.token))[0] === 401);
res("signing in to a turned-off team", (await call("POST", "/api/login", { team: "1111", username: "aown", password: "OwnerPass1" }))[0] !== 200);

console.log("=== Netlify routes ===");
{
  const src = (await import("node:fs")).readFileSync(new URL("./.alpha-under-test.mjs", import.meta.url), "utf8");
  const handled = [...new Set([...src.matchAll(/path === "(\/api\/[a-z-]+)"/g)].map((m) => m[1]))];
  const listed = JSON.parse(src.match(/path: (\[[^\]]*\])/)[1]);
  const missing = handled.filter((p) => !listed.includes(p));
  fine("every route the server handles is reachable on Netlify", !missing.length, missing.join(", "));
}

console.log("----");
console.log(bad ? `${bad} PROBLEM(S)` : "all good");
process.exitCode = bad ? 1 : 0;
