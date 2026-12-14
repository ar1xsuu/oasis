// Vercel serverless function — handles the Discord OAuth2 "authorization code"
// exchange server-side, so the Discord client secret and the Supabase secret
// key never reach the browser. Mapped to the clean path /callback by
// vercel.json, so the Discord app's redirect URI can stay tidy.
//
// Flow:
//   1. Check the `state` param against the `oasis_oauth_state` cookie the
//      frontend set before redirecting to Discord (CSRF protection).
//   2. Exchange the authorization `code` for a Discord access token.
//   3. Fetch the Discord profile (id, username, avatar) with that token.
//   4. Find or create a matching Supabase Auth user, and keep a `profiles`
//      row in sync — using the Supabase SECRET key (service-role access),
//      which only this server-side function ever touches.
//   5. Mint a one-time Supabase sign-in link and send the browser straight
//      to it; Supabase verifies it and redirects on to the site with a
//      real session in the URL.
//
// Environment variables to set in Vercel (Project Settings → Environment
// Variables), never in index.html:
//   DISCORD_CLIENT_ID
//   DISCORD_CLIENT_SECRET
//   SUPABASE_URL
//   SUPABASE_SECRET_KEY        (starts with sb_secret_ — service-role access)

export default async function handler(req, res) {
  const { code, state: stateParam, error: discordError } = req.query;
  const origin = `https://${req.headers.host}`;

  function failure(message) {
    res.redirect(302, `${origin}/?error=${encodeURIComponent(message)}`);
  }

  if (discordError) return failure(String(discordError));
  if (!code || !stateParam) return failure('missing_code_or_state');

  // 1. CSRF check against the cookie set right before the Discord redirect
  const cookieHeader = req.headers.cookie || '';
  const cookieState = cookieHeader
    .split(';')
    .map((c) => c.trim())
    .find((c) => c.startsWith('oasis_oauth_state='))
    ?.split('=')[1];
  if (!cookieState || cookieState !== stateParam) return failure('state_mismatch');
  res.setHeader('Set-Cookie', 'oasis_oauth_state=; Max-Age=0; Path=/');

  const { DISCORD_CLIENT_ID, DISCORD_CLIENT_SECRET, SUPABASE_URL, SUPABASE_SECRET_KEY } = process.env;
  if (!DISCORD_CLIENT_ID || !DISCORD_CLIENT_SECRET || !SUPABASE_URL || !SUPABASE_SECRET_KEY) {
    return failure('server_not_configured');
  }

  try {
    // 2. Exchange the code for a Discord access token
    const tokenRes = await fetch('https://discord.com/api/oauth2/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: DISCORD_CLIENT_ID,
        client_secret: DISCORD_CLIENT_SECRET,
        grant_type: 'authorization_code',
        code: String(code),
        redirect_uri: `${origin}/callback`,
      }),
    });
    if (!tokenRes.ok) return failure('discord_token_exchange_failed');
    const tokenJson = await tokenRes.json();

    // 3. Fetch the Discord profile
    const meRes = await fetch('https://discord.com/api/users/@me', {
      headers: { Authorization: `Bearer ${tokenJson.access_token}` },
    });
    if (!meRes.ok) return failure('discord_profile_fetch_failed');
    const me = await meRes.json();

    const discordId = me.id;
    const username = me.username;
    const avatarUrl = me.avatar
      ? `https://cdn.discordapp.com/avatars/${discordId}/${me.avatar}.png`
      : `https://cdn.discordapp.com/embed/avatars/${Number(BigInt(discordId) >> 22n) % 6}.png`;

    // 4. Find or create the matching Supabase Auth user
    const admin = (path, init = {}) =>
      fetch(`${SUPABASE_URL}${path}`, {
        ...init,
        headers: {
          apikey: SUPABASE_SECRET_KEY,
          Authorization: `Bearer ${SUPABASE_SECRET_KEY}`,
          'Content-Type': 'application/json',
          ...(init.headers || {}),
        },
      });

    const linkLookup = await admin(`/rest/v1/discord_links?discord_id=eq.${discordId}&select=user_id,email`);
    const linkRows = await linkLookup.json();
    let userId, email;

    if (Array.isArray(linkRows) && linkRows.length) {
      ({ user_id: userId, email } = linkRows[0]);
    } else {
      email = `discord-${discordId}@oasis.internal`;
      const createRes = await admin('/auth/v1/admin/users', {
        method: 'POST',
        body: JSON.stringify({
          email,
          email_confirm: true,
          user_metadata: { discord_id: discordId, username, avatar_url: avatarUrl },
        }),
      });
      const created = await createRes.json();
      if (!createRes.ok || !created.id) return failure('supabase_user_create_failed');
      userId = created.id;

      await admin('/rest/v1/discord_links', {
        method: 'POST',
        headers: { Prefer: 'return=minimal' },
        body: JSON.stringify({ discord_id: discordId, user_id: userId, email }),
      });
    }

    // Keep the profile row in sync on every login (service role bypasses RLS)
    await admin('/rest/v1/profiles?on_conflict=user_id', {
      method: 'POST',
      headers: { Prefer: 'resolution=merge-duplicates,return=minimal' },
      body: JSON.stringify({
        user_id: userId,
        discord_id: discordId,
        username,
        avatar_url: avatarUrl,
        last_login: new Date().toISOString(),
      }),
    });

    // 5. Mint a one-time sign-in link and send the browser straight to it.
    // Supabase's own /auth/v1/verify endpoint (behind action_link) checks it
    // and redirects on to redirect_to with a real session in the URL hash.
    const linkRes = await admin('/auth/v1/admin/generate_link', {
      method: 'POST',
      body: JSON.stringify({
        type: 'magiclink',
        email,
        options: { redirect_to: `${origin}/` },
      }),
    });
    const linkJson = await linkRes.json();
    if (!linkRes.ok || !linkJson.action_link) return failure('link_generation_failed');

    return res.redirect(302, linkJson.action_link);
  } catch (err) {
    console.error(err);
    return failure('unexpected_error');
  }
}
