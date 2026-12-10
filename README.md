# Alpha Scouting

Scouting notes for FRC teams. Each team gets its own private team space: its own accounts, notes,
events, picklist and schedule. The site owner approves new teams.

## Set up on Netlify
1. Add a new site from this repo, using the `alpha` branch.
2. In Site settings → Environment variables, add `ADMINS` with your username (for example `evan`),
   and `TBA_KEY` with a free read key from thebluealliance.com/account so match schedules fill in by themselves.
3. Deploy, open the site, tap "New scout? Create an account" and make the account named in `ADMINS`.
   Leave the team code blank. That account runs the site. Nobody else can set up a new site.

## Tests
`sh tests/run-alpha.sh` (Node 22+) runs the attacker tests against the server code.
