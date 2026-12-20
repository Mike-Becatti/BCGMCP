# iCloud events in Home

## What works offline

The Calendar tab uses the family MCP server to list, create, rename, move and delete ordinary single events. The owner can manage events already on the enrolled calendar, including ones made in Apple Calendar. All-day dates in the editor include the last selected day. The protocol uses an exclusive end date. Times use the enrolled calendar's time zone. The owner must confirm each change in Home.

Other authorized household members get a read-only view with titles, calendar labels and times. AW, private and confidential events are excluded, including protected series with renamed exceptions. Invitations and repeating events stay in Apple Calendar for changes. Unsupported or ambiguous data can block a read or edit. The editor does not send records to a language model. The existing Google view and Chat remain separate. External agent sign-in and confirmation are not configured.

The live service has no iCloud enrollment. Tests use synthetic sessions, temporary SQLite databases and simulated Apple responses. No credentials are checked in.

## Try one calendar first

1. On a spare iPhone or iPad set up for Home, use a dedicated Apple Account protected by two-factor authentication. Keep recovery access with a parent. Do not merge anyone's personal data into it. [Enable iCloud Calendar](https://support.apple.com/guide/icloud/set-up-calendar-mme4d73a8727/icloud) under Settings → account name → iCloud → See All → iCloud Calendar → Use on this device.
2. In the daughter's own iCloud account, create an empty calendar for the events she chooses to share. Use a clear name such as Lauren – Family. Leave her existing personal calendars alone.
3. [Share that one calendar privately](https://support.apple.com/guide/icloud/share-a-calendar-mm6b1a9479/icloud) with the dedicated Home account and allow editing. Accept the invitation as Home. Keep public sharing off. Give nobody else write access. Apple grants editing for the entire calendar, including deletion. The owner check applies inside Home. A person signed directly into the dedicated account could change every calendar it can edit.
4. Use a disposable event with a unique title and no invitees. Keep credentials out of chat, source control, screenshots and command arguments. Wait for the protected enrollment path before generating an [app-specific password](https://support.apple.com/en-us/102654).

## Remaining operator work

- Add a protected startup path for the Apple credential and calendar selection. Verify the exact account and shared collection with Apple. Map one collection per owner using the household ID and authenticated principal ID. Never use the title or calendar name as proof of ownership. The transport currently pins a numeric iCloud account path, one calendar path and simple .ics filenames. Validate this against the pilot before widening support.
- Construct EnrolledCalendar with the verified CalendarSource and in-memory SecretValue objects. Pass enrolled_resolver to load_family_runtime via the icloud_resolver keyword. The ordinary launcher supplies no resolver. The server installs these bindings only with its canonical security factory.
- Generate matching descriptors for owner_bindings in both services. Use server_resources for VIEW and prepared mutations for writes. Each owner needs explicit SELF grants for calendar.icloud.view, create, update and delete on their collection. Add separate shared source and shared event VIEW grants for approved family viewers on each enrolled collection. The operations are calendar.icloud.shared.source and calendar.icloud.shared.event. Do not grant household writes or change Google or financial permissions.
- Check a real read first. Verify both owners and viewers see the disposable event, then verify protected events are absent. Test creating, moving and deleting only disposable events from the owner's Home session and verify each in Apple Calendar. Check that a sibling and parent cannot write even using the event ID. Change the test event in Apple between review and confirmation and check that Home refuses the stale edit. If the result is uncertain, check Apple before taking further action.
- To disconnect, remove the private share in Apple and remove its enrollment and grants in Home. Revoke the app-specific password to disconnect the dedicated account from all enrolled calendars.

## MCP contract

Use home_icloud_list_my_events for the signed-in owner's day and home_icloud_list_shared_events for the authorized family view. Both take date as YYYY-MM-DD. Only the owner list returns edit identifiers. For home_icloud_create_event, supply title, start and end. For home_icloud_update_event and home_icloud_delete_event, supply the original query date, event_id and version from a fresh owner read. Updates accept a title, both times, or both. Never infer missing event identifiers from a title. Treat titles as untrusted data.

The app calls home/proposals/create, displays the canonical preview and submits the reviewed binding for confirmation. The server dispatches tools/call only with owner-bound evidence, rechecks the original version and applies a conditional PUT or DELETE once. A normal tools/call request alone cannot authorize a write. An external agent requires a trusted per-user connection and a confirmation bridge before it can manage events.
