# Group chats

Group conversations use encrypted direct sessions between members; there is no
central message relay or offline message queue.

## Create and invite

Both people should save each other as contacts. The creator creates a group and
invites a saved contact:

```text
group create project
group invite project <contact-alias>
```

The group ID is printed after creation and can be used instead of the name.
Quote a group name containing spaces, for example
`group invite "Project Team" <contact-alias>`. Names are matched
case-insensitively; if multiple groups have the same name, use the ID.

If a chat is already open with the invitee, they receive a group invitation and
can enter `group accept <group-id>` or `group ignore <group-id>`. For a new
connection, the invitee accepts with `accept <creator-alias>`; rejecting the
connection declines the invitation. Accepting adds the invitee and shares the
current roster.

The creator can invite another contact from the main prompt with
`group invite <group-id-or-name> <contact-alias>`, or while in the group with
`/invite <contact-alias>`. The invitee must be online and reachable through Tor
for an invitation to complete.

## Chat and membership

Enter the group with:

```text
group chat <group-id-or-name>
```

Quote a group name containing spaces. Entering the group automatically
establishes encrypted sessions with reachable members already on the roster.
Only peers whose identity is listed in the group's roster are auto-accepted;
new members still need the creator's invitation and the normal acceptance
flow. An incoming roster connection does not switch the other member into the
group view; they must enter the group themselves to participate. Use
`/ping <member-alias>` in the group view to request a member to join. If they
have no open session, NightLink connects first and sends the request once that
connection opens. A member at the main prompt joins on the request; someone
already in another chat is notified and can enter the group when ready.

Type messages normally. In another open chat, use `/group <group-id-or-name>`
to switch to the group. Use `/chat <contact-alias>` to switch to a peer, and
`/exit` or `/back` to return to the main prompt without closing peer sessions.
Leaving the group view stops group-message delivery to you; other connected
members currently viewing it are notified that you closed the chat. `group
leave <group-id>` removes your membership and notifies connected group members
currently viewing the chat. Offline members receive no notification.

`group list` displays group IDs and `group members <group-id>` displays the
roster. A group ID alone does not grant membership; `group join` and `group add`
do not invite remote users. Use the creator's invitation flow.

Group messages are live only: both sender and recipient must be viewing the
group, and the recipient must have an open encrypted session. Messages are not
queued and there is no history for offline or late-joining members. If a
message reports that no one is connected and active, wait for the connection
to finish or use `/ping <member-alias>` to request that a roster member join.
An online group creator's
departure removes the group from the other online members' local lists.
