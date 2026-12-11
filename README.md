# BTR Scouting

Scouting apps for The R.O.C.K. (FRC 144 Operation Orange and 325 Respawn Robotics).

| Folder | What it is |
|---|---|
| `alpha/` | **Alpha Scouting**, the current app at alpha-scouting.netlify.app. Many teams, each with its own private team space. |
| `team-page/` | R.O.C.K. Scout Notes 1.x, the single-team app for 144 and 325 (final version before Alpha). |
| `main/` | Same as `team-page/`. It was the branch the old site deployed from. |
| `multi-team/` | The first multi-team version, which Alpha Scouting grew out of. |

Each folder is a complete Netlify site: static files in `public/`, the server in `netlify/functions/`, and attack tests in `tests/`.
To deploy one on Netlify, set its base directory to that folder.
