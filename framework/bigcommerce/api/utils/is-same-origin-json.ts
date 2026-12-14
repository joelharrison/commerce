import type { NextApiRequest, NextApiResponse } from 'next'

function headerValue(value: string | string[] | undefined) {
  return Array.isArray(value) ? value[0] : value
}

// Endpoints that set the customer session must not be reachable from a
// cross-site form. Browsers only send `application/json` cross-origin after a
// CORS preflight, which this app never approves, so requiring it (plus
// rejecting requests the browser marks as cross-site) blocks login CSRF.
export default function isSameOriginJson(
  req: NextApiRequest,
  res: NextApiResponse
) {
  const contentType = headerValue(req.headers['content-type']) ?? ''
  const mediaType = contentType.split(';')[0].trim().toLowerCase()
  const fetchSite = headerValue(req.headers['sec-fetch-site'])?.toLowerCase()
  const body = req.body

  if (
    mediaType !== 'application/json' ||
    fetchSite === 'cross-site' ||
    !body ||
    typeof body !== 'object' ||
    Array.isArray(body)
  ) {
    res.status(403).json({
      data: null,
      errors: [{ message: 'Invalid request', code: 'invalid_request' }],
    })
    return false
  }

  return true
}
