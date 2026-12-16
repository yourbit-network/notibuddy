---
name: notibuddy-setup
description: Connect and verify a paired iPhone, iPad, or Apple Watch with the bundled NotiBuddy MCP connector over OAuth. Use when setting up or troubleshooting NotiBuddy in Claude.
---

# NotiBuddy Setup & Diagnostics

Help the user connect NotiBuddy to Claude safely through the bundled hosted MCP connector (`https://mcp.notibuddy.app/mcp`) without exposing pairing codes in chat transcripts.

## Privacy Rules

- **Only approve pairing codes that the user initiated themselves.** Never print active 8-character pairing codes or OAuth links in public or shared logs.
- Keep any personal notification or approval content concise and mark lock-screen-sensitive prompts with `sensitive: true`.

## Step-by-Step Verification

1. **Check current pairing status:** Call `notibuddy_list_destinations`. If a paired device is returned, skip to step 3.
2. **If no destination is paired yet:**
   Guide the user through pairing via the bundled NotiBuddy connector:
   - Install the **NotiBuddy** app on iPhone or iPad ([App Store](https://notibuddy.app/go/app-store/mcp-claude-dir?c=claude)) and allow notifications when prompted.
   - Connect NotiBuddy from the [Claude Directory](https://claude.ai/directory/notibuddy) (or the plugin's **Connectors** tab in Claude) to open `https://mcp.notibuddy.app/oauth/authorize`, which shows an **8-character pairing code** (such as `K7M9-P4QX`).
   - In NotiBuddy on iPhone/iPad, open **Connect → Add a connection** (or **+ Add**), enter the 8-character pairing code under **Connect an AI agent**, approve on the device, and return to the browser tab to complete sign-in.
3. **Confirm two-way delivery:**
   Call `notibuddy_notify` with `{ "title": "NotiBuddy connected", "message": "Tap OK to confirm two-way replies.", "options": ["OK"] }`. Confirm setup only after receiving a verified `status: "resolved"` reply.
4. **Troubleshooting:**
   - If notifications do not arrive, confirm NotiBuddy has notification permissions enabled in iOS Settings and an active internet connection.
   - To switch devices or re-pair cleanly, disconnect **NotiBuddy** in Claude connector settings (revoking the OAuth token) and connect again via OAuth.
