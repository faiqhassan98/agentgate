import { randomUUID } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Request, RequestHandler } from 'express';
import pinoHttp from 'pino-http';
import type { Logger } from 'pino';
import { serializeError } from './serializeError';

/**
 * Request IDs and the one request log line.
 *
 * Every request gets a gateway-generated ID, returned in X-Request-Id and
 * logged as req_id. A client's X-Request-Id is never used as the ID; when it
 * is a short plain token it is logged as client_request_id, otherwise dropped.
 *
 * The request line is an allowlist: method, path without its query string,
 * content length and type, status, duration, and the authenticated actor and
 * role; aborted: true if the client hung up first. No headers, no body, no query string.
 */

export const REQUEST_ID_HEADER = 'X-Request-Id';
const CLIENT_REQUEST_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const MEDIA_TYPE_RE = /^[A-Za-z0-9!#$&^_.+-]{1,64}\/[A-Za-z0-9!#$&^_.+-]{1,64}$/;
const MAX_PATH_LENGTH = 512;

export function validClientRequestId(v: unknown): string | undefined {
  return typeof v === 'string' && v.length <= 128 && CLIENT_REQUEST_ID_RE.test(v) ? v : undefined;
}

export function requestId(): RequestHandler {
  return (req, res, next) => {
    const id = randomUUID();
    req.id = id;
    res.setHeader(REQUEST_ID_HEADER, id);
    const client = validClientRequestId(req.headers['x-request-id']);
    if (client !== undefined) res.locals['clientRequestId'] = client;
    next();
  };
}

function pathOnly(url: string | undefined): string {
  if (!url) return '';
  const q = url.indexOf('?');
  const p = q === -1 ? url : url.slice(0, q);
  return p.length > MAX_PATH_LENGTH ? p.slice(0, MAX_PATH_LENGTH) : p;
}

function contentLength(v: unknown): number | undefined {
  const s = Array.isArray(v) ? v[0] : v;
  if (typeof s === 'number' && Number.isSafeInteger(s)) return s;
  if (typeof s === 'string' && s.length <= 15 && /^[0-9]{1,15}$/.test(s)) return Number(s);
  return undefined;
}

function mediaType(v: unknown): string | undefined {
  const s = Array.isArray(v) ? v[0] : v;
  if (typeof s !== 'string' || s.length > 256) return undefined;
  const semi = s.indexOf(';');
  const t = (semi === -1 ? s : s.slice(0, semi)).trim();
  return MEDIA_TYPE_RE.test(t) ? t.toLowerCase() : undefined;
}

export function serializeRequest(req: IncomingMessage): Record<string, unknown> {
  const r = req as IncomingMessage & { originalUrl?: string };
  return {
    method: req.method,
    path: pathOnly(r.originalUrl ?? req.url),
    content_length: contentLength(req.headers['content-length']),
    content_type: mediaType(req.headers['content-type']),
  };
}

export function serializeResponse(res: ServerResponse): Record<string, unknown> {
  return {
    status: res.statusCode,
    content_length: contentLength(res.getHeader('content-length')),
    content_type: mediaType(res.getHeader('content-type')),
  };
}

/** Bound when the response has finished, so the actor is known. */
function finishProps(req: IncomingMessage, res: ServerResponse): Record<string, unknown> {
  // The client closed the request before it was answered in full (status is then not one it received).
  const aborted = res.destroyed && !res.writableFinished && !res.err;
  if (!res.headersSent && !aborted) return {}; // request start: nothing yet
  const r = req as Request;
  const props: Record<string, unknown> = aborted ? { aborted: true } : {};
  if (r.identity) { props['actor_id'] = r.identity.actorId; props['role'] = r.identity.role; }
  const locals = (res as ServerResponse & { locals?: Record<string, unknown> }).locals;
  if (typeof locals?.['clientRequestId'] === 'string') props['client_request_id'] = locals['clientRequestId'];
  return props;
}

export function httpLogger(logger: Logger): RequestHandler {
  return pinoHttp({
    logger,
    genReqId: (req) => req.id ?? randomUUID(),
    quietReqLogger: true,
    customAttributeKeys: { reqId: 'req_id', responseTime: 'duration_ms' },
    wrapSerializers: false,
    serializers: { req: serializeRequest, res: serializeResponse, err: serializeError },
    customProps: finishProps,
    // res.err counts too: an error after headers were sent leaves status 200.
    customLogLevel: (_req, res, err) =>
      err || res.err || res.statusCode >= 500 ? 'error' : res.statusCode >= 400 ? 'warn' : 'info',
    customSuccessMessage: () => 'request completed',
    customErrorMessage: () => 'request failed',
    autoLogging: { ignore: (req) => req.url === '/health' || req.url === '/ready' },
  }) as unknown as RequestHandler;
}
