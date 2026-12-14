import { serialize } from 'cookie'
import { LogoutHandlers } from '../logout'

const PLACEHOLDER_ORIGIN = 'http://store.invalid'

// Browsers treat `//`, `/\`, and paths with tabs or newlines stripped out as
// another host, so only a single leading slash followed by printable ASCII
// (excluding backslash) is accepted, and it must still resolve to our origin.
const SAFE_RELATIVE_PATH = /^\/(?![/\\])[\x21-\x5B\x5D-\x7E]*$/

export function getSafeRedirect(redirectTo?: string): string | undefined {
  if (typeof redirectTo !== 'string' || !SAFE_RELATIVE_PATH.test(redirectTo)) {
    return
  }

  try {
    const url = new URL(redirectTo, PLACEHOLDER_ORIGIN)
    if (url.origin !== PLACEHOLDER_ORIGIN) return
  } catch {
    return
  }

  return redirectTo
}

const logoutHandler: LogoutHandlers['logout'] = async ({
  res,
  body: { redirectTo },
  config,
}) => {
  // Remove the cookie
  res.setHeader(
    'Set-Cookie',
    serialize(config.customerCookie, '', { maxAge: -1, path: '/' })
  )

  const safeRedirect = getSafeRedirect(redirectTo)

  if (safeRedirect) {
    res.redirect(safeRedirect)
  } else {
    res.status(200).json({ data: null })
  }
}

export default logoutHandler
