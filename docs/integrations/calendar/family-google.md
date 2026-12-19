# Connect the family Google calendar

This first release reads one Google calendar for five existing Home members. It leaves Google in charge of editing. You can keep using the existing app during setup. The setup script does not publish changes or restart Home.

## Who can see events

| Home group | Ordinary events | AW, Private or Confidential |
|---|---|---|
| Parent (two selected accounts) | Full details available | Full details available |
| Kid (the other three accounts) | Times and titles | Nothing, including no busy indicator |

Select the two Parents by their actual logins. The review uses their permanent Home account IDs. A person's age, name or administrative role does not grant access to private events. This choice only controls this calendar. It grants no budget access. Any future YNAB connection must be a separate, optional, per-person authorization.

The server treats AW as a standalone word in the event title, including “aw” and “AW appointment”. “Away game” stays visible. The same restriction applies to untitled entries, private and confidential events, and recurring instances whose parent series is protected or cannot be classified. For new private events, choose **Private** in Google Calendar. For a whole series, change the series. An individual private occurrence stays private even if its series is shared. A failed Google read should be treated as unavailable.

**Check direct access before rollout.** Home can only control results from Home. Check Google sharing, shared account logins, subscriptions, invitations and copies. [Google may still show private entries as busy](https://support.google.com/calendar/answer/34580). Do not give the Kids direct access to this mixed calendar if they must see no trace of protected events. If direct sharing must remain, keep sensitive events on a separate calendar shared only between Parents. Previously disclosed data cannot be recalled.

## First connection

1. Sign into Google Cloud with the Google account that owns the shared calendar. Use a dedicated project. Enable the [Calendar API](https://console.cloud.google.com/apis/library/calendar-json.googleapis.com) and configure [Google Auth Platform](https://support.google.com/cloud/answer/15544987). For an external project in Testing, add the owning account as a test user. [Testing grants may expire after seven days](https://support.google.com/cloud/answer/15549945). Confirm a durable audience choice before relying on automatic refresh.
2. Open [Clients](https://console.cloud.google.com/auth/clients), choose Create client, and select **Desktop app**. Download the JSON to a private local folder on a fixed drive. Keep this dedicated Google client, its contents, the authorization URL and any codes out of chat and source control. [Google Desktop client instructions](https://developers.google.com/workspace/calendar/api/quickstart/python).
3. In a private Windows PowerShell 7 console with Docker Desktop running, run the following from the calendar worktree. Use no transcription, recording or redirection. Omit `-RunSetup` for a metadata-only preview.

```powershell
& .\apps\family-pwa\deploy\Connect-FamilyCalendar.ps1 -RunSetup
```

4. Enter the local JSON path at the prompt. If prompted to restrict its permissions, check the path carefully before typing PROTECT. Only use the newly downloaded desktop client. Choose the responsible Home account. Initialization provisions three local Docker volumes. The script uses the Home production policy as read-only input.
5. Follow the private consent URL on this computer. Allow only sign-in, read-only event access and read-only calendar list access. Pick **one** shared family calendar that the account can read including private details. Choose the two Parent numbers from the list. Verify both names and logins in the proposed Parent/Kid grouping. Type PREPARE to save the private review. This does not apply it.
6. Stop when you see `sharing_prepared_NOT_applied`. Report only that status or a sanitized error. If interrupted, verify the last successful state before any retry. Use `-StartAt Connect` only after confirmed initialization with no connection. Use `-StartAt Review` only after confirmed connection while access is current. No automatic retries.

### If the browser returns to Home but connection stops

A browser redirect alone does not prove a connection. On error share only the fixed text after **Home Calendar setup code**. Never paste a URL, a callback query or a token. REQUEST and INVALID_CALLBACK indicate local callback problems. INCOMPLETE_GRANT indicates the requested scope set was not granted. EXCHANGE codes identify the token exchange. IDENTITY codes identify identity verification. CALENDARS codes identify discovery of the eligible calendar list. An interrupted setup after selection needs a local state check before resuming.

## Release checklist

- Keep the existing private app running until the maintenance window. Review the proposed permissions and direct Google sharing first. Never put operator key or refresh-token volumes into the family app.
- Use the deployment directory containing the actual Compose files and mounted policy. The connection helper discovers the running policy. The maintenance script enforces a fixed path relative to the deployment directory. Do not copy secrets or create a substitute policy to fit a worktree. Promote the tested release scripts to the real deployment directory under change control.
- Resolve Windows ownership and ACLs for the config directory, deployment environment file and maintenance directory. Preserve recovery access. Recheck bindings and all current databases including schema histories 8 (security), 3 (app), 1 (delivery). Rehearse backup verification and restoration with the full existing release before approval. Check for in-flight requests before and after stopping writers.
- Use the reviewed signed backup and activation workflow. Confirm token freshness before applying. Set up monitored refresh separately with the private operator after Google consent. The connection helper creates no schedule. Plan for session revocation and manual recovery on partial publication. Do not simply point an older image at changed policy or data.
- Verify real device sign-in, ordinary and protected instances for both groups, loss of access, a token refresh, app restart, and existing task workflows. Test the Day and Week API results directly. Do not share protected screenshots or export the calendar to an agent.

## Windows activation details

The live app uses the login, chat-readonly and task overlays. Delivery uses delivery, delivery-auto and tasks. The maintenance launcher combines those five files and reads only the locked board ID from the existing app. Do not put a Todoist token in the environment file to satisfy the generic Compose configuration. The existing file-based credentials remain in place. All three replacement services must retain their original policy bindings. Only the app gets the read-only source volume.

The private Google review is tied to a particular access version. Before stopping services check the review against the current policy, registry and access lifetime. If the grant has expired, refresh using the private operator and prepare a fresh review with `-RunSetup -StartAt Review` before maintenance. Do not refresh during a maintenance window. After launch, verify refresh before relying on ongoing availability.

After the writers stop, the installed app image copies the four read-only directories to temporary memory, creates a coordinated signed backup in the protected run folder and tests restoring all three databases into temporary memory. The backup job has no network. A failed check leaves the review unapplied if the operator has not exported yet. On any failure inspect the last completed step, stopped services and protected recovery evidence before proceeding. For the first release, confirm removal of any separate Kid access in Google before considering privacy verified.

## First release operation

The signed backup is produced on a Linux memory filesystem so owner-only permissions work. The three database files and signed manifest are copied to the private, ACL-checked Windows backup directory. The restore test reads those actual files. Initialization uses the same file-backed task credentials as the normal family app child. No task credentials belong in Compose environment files.

**Do not run initial activation again for routine renewal.** The limited Windows task `BCG Home Calendar Refresh` uses PowerShell 7 and the protected `%LOCALAPPDATA%\BCGHomeCalendar` directory. It checks every 15 minutes and skips publication if a success occurred less than 25 minutes ago. It requires the Windows user to be signed in and Docker Desktop running. It uses no stored Windows password. The script checks the operator helper hash, app image and read-only source volume. Review and update its pins with future releases.

Check the last result with `Get-ScheduledTaskInfo -TaskName 'BCG Home Calendar Refresh'`. A zero result means success or a recent successful renewal. Check freshness in `last-refresh.utc` (Unix seconds). Code 10 indicates a preflight or local lock problem. Code 20 or a lingering `refresh.pending` requires operator investigation. Do not delete the marker to force a retry. Review the operator state and reconcile pending publication first. A Google grant that expires or is revoked requires human attention.

## Schedule questions in Home Chat

Ask in your own words, then follow up. For example, try "How busy are we next week?", "Just the afternoons", then "Any conflicts?" Home can read up to seven consecutive days at a time. Home builds the agenda from every matching visible event, including all-day events when you filter by time of day. A model introduction is optional. When a follow-up changes only the hours, Home keeps the previous operation, dates and title filter and reads the calendar again. A request for openings explicitly switches to availability. Editing stays in Google Calendar. Check the Calendar tab for the underlying schedule, especially before making plans.

Home sends the question, date context and recent questions and plans to the configured OpenAI API. Avoid typing private details into Chat. Only the server chooses the signed-in calendar and checks the session and per-event access. It fetches fresh summaries on each turn. A second, tool-free model call may receive ordinary titles and times only when the selected events are all approved for disclosure. Mixed, protected and unclassified results stay local. Home calculates availability from visible busy events. For Kids, an opening never implies a Parent is free.

Calendar answers are temporary and clear on the next message, tab change or sign-out. Home keeps up to three recent questions and query plans in memory for 15 minutes of inactivity per session and conversation. It saves no calendar answers to chat history. Model requests use store=false. The family deployment shares 30 attempted OpenAI calls per rolling hour across all Chat features. A separate chat-usage.sqlite3 file stores reservation timestamps only. The Calendar tab and basic local date shortcuts remain available at the limit. A failed read is never an empty schedule.

## Renewal recovery

Use the installed private PowerShell helper only after checking the pending state. The operator checks the existing Google identity and calendar before publishing a fresh grant. A successful interactive recovery retires the old pending marker and restarts the renewal interval. Never send a browser address to support.

```powershell
& "$env:LOCALAPPDATA\Microsoft\WindowsApps\pwsh.exe" -NoProfile -File "$env:LOCALAPPDATA\BCGHomeCalendar\Reconnect-FamilyCalendar.ps1"
```

The Windows task also retains fixed operator failure codes in the pending marker. Code 31 means an issue time still in the future after waiting. Code 32 means the exchange was rejected, 33 indicates different scopes, 34 indicates an exchange error, 35 an identity check failure and 36 another grant validation error. These codes stop automated attempts. The local clock check makes no extra Google requests and keeps strict issue and expiration checks.

## Local image evidence

The initial Chat shortcut came from `89797b6988e292a596994aac452fddd91fcf99aa`. The follow-up release adds calendar date routing and corrects model instructions. Its source revision is `a6baecb1cecbbeec2e1f1e47912250a1337364a6`. The cache and server fallback release is built from `6025ba4e8bdb0f1a149eabf4a0f2f19c0c8e962a` on top of the follow-up image. The cache fix image was `home-family-calendar-candidate@sha256:d997154e713b039c78b9769dd76f8b367fd4218209617576d2dd515756784b55`. The first conversational calendar app was `home-family-calendar-candidate@sha256:17e60ca0be128fd24541ca78d34039d3b4efb8c0847b7889f89e29aa8bd314db` from `714506c91140217aa5f247d8dfd6ef846ed60fef`. The complete agenda release used `home-family-calendar-candidate@sha256:033ae496d1257622a673bf8c7f7533067f29d7cd554b0e087a4910e6468f085c` from `cea127f7031b9430eefc5f91607f61c08e0793a1`. The deployed time-filter update uses `home-family-calendar-candidate@sha256:10559abd4cfed90c5df78c2b4bd7fff1dfd5c514c6225887e8d493a17b27beb5` from `c431a4c336155d787f063361e7e188dd87f31164`. The app override also sets HOME_PWA_MODEL_REQUEST_LIMIT to 30. Keep the installed renewal helper pinned to that app digest. Verify that the shell and service worker always return 200 and Cache-Control no-store even for earlier releases’ conditional requests. A size and timestamp comparison alone can incorrectly identify a different static bundle as current. Ingress and reconciliation remain on the original app image. The updated renewal operator is `home-google-operator@sha256:5b0b33d1e29a2f7319a5115d9807ac4aecf1a5f7ad9bafece034999214790624` from `6ff0692ba09a2d7a3152950927d6361974a3e2b4`. Preserve the deployment override for the app on future Compose runs. The first-connection script and original images below describe the initial activation only.


The private operator uses commit `061a73d0025d797896430d59a6f689ab296bbd6d`. The app was packaged from commit `4334c344b8775d3ee93143ced7d567dd5502be9c`. The helper checks both local image digests and their source revision. Both images reuse earlier pinned local layers and replace the Python Home package. The app package, backend and built frontend were compared with the worktree, allowing for text line endings.

- App and ingress candidate `home-family-calendar-candidate@sha256:cdf69df4c3ab9a34879144d1fa9c02638083c4d8373ede8f5df146a7aefbb688`
- Private operator candidate `home-google-operator@sha256:a325631c0ebf0cede3d93b5f09a9a149fc499974b41c183f382a818856d2c993`

Treat the older connection guides and candidate images as historical references. This release uses one calendar and a two-group review.
