# SkillSwap

SkillSwap is a responsive student skill-exchange app built with HTML, CSS, vanilla JavaScript, and a Node.js/SQLite backend. The backend uses Node built-ins only.

## Run the application

Requirements: Node.js 22.13 or later.

1. Open the `SkillSwap_Final` folder in VS Code or a terminal.
2. Copy `.env.example` to `.env` if you want to configure an administrator or database path.
3. Start the server with `npm.cmd start` on Windows or `npm start` elsewhere.
4. Open `http://localhost:3000`. Signed-out visitors land on login; signing in opens the dashboard.
5. Create an account on the signup page. Backend accounts receive 30 one-time starter credits.

The server creates `data/skillswap.sqlite` automatically. Set `PORT`, `DATABASE_PATH`, `SESSION_TTL_DAYS`, and `COOKIE_SECURE` in `.env` to override the defaults. Do not expose the server over an untrusted network without adding production-grade deployment controls.

## Provision an administrator

Set both `ADMIN_EMAIL` and an `ADMIN_PASSWORD` of at least 12 characters in `.env`, then start the server. The account is created or promoted to administrator at startup. Remove these credentials from the environment after provisioning and store the password securely. The admin console is protected by server-side role checks.

## Features

- Login-first private pages and server-side password hashing/session cookies.
- Profiles with public, same-college, or private visibility.
- Skill listings and category-grouped discovery, skill matching, and swap requests.
- Direct messages with periodic refresh, notifications, session scheduling, and completion confirmation.
- Credit wallet, session rewards, reviews, certificates, achievements, and leaderboard.
- Independent page navigation with a responsive collapsible sidebar, notification counts, and dedicated achievements and leaderboard views.
- Light and dark appearance themes, honoring the system preference until a browser preference is saved.
- Campus Connect event discovery, inter-college feeds, student event updates and galleries, social interactions, college follows, and featured achievements. Student submissions require administrator approval before publication.
- Rule-based skill-gap suggestions and learning roadmaps.
- Manual student-verification review, account blocking/reporting, account-deletion requests, and administrator moderation.

## Development and tests

- `npm.cmd test` runs the built-in Node test suite on Windows (`npm test` elsewhere).
- `GET /api/health` reports server/database availability.
- All server APIs require login except health, registration, login, and logout. Admin routes additionally check the administrator role.

## Prototype limitations

- The mentor, skill-gap analysis, and roadmaps are rule-based; no external AI service is configured.
- Email verification/delivery, secure student-document upload, live video meetings, and realtime push are not configured. Student verification is a manual admin review and must not include ID document uploads.
- Credits are an in-app learning measure, have no cash value, and cannot be withdrawn.
- Certificates document participation in a SkillSwap session and are not accredited academic qualifications.
- Production deployment still requires operational security review, HTTPS/reverse-proxy configuration, backups, retention policies, and monitoring.

For a browser-only visual demo without the server, use Live Server. That mode uses LocalStorage and includes the fictional sample account `rubesh@skillswap.demo` / `123456`; it is not secure authentication and should not be used for real credentials or personal data. Backend mode does not include that demo account.
