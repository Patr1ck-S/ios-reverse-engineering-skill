# API Extraction Patterns

Use API extraction as offline static triage only. Do not call discovered hosts, replay requests, fuzz paths, or validate credentials.

## URL And Domain Clues

Look for:

- `https://`, `http://`, `wss://`, and `ws://` URLs.
- Hostnames embedded without schemes.
- Environment names such as `api`, `staging`, `dev`, `prod`, `gateway`, `graphql`, `socket`, or `cdn`.
- Mobile backend clients such as Alamofire, AFNetworking, Apollo, URLSession, SocketRocket, Starscream, Firebase, or React Native networking modules.

## REST Clues

REST-like paths often include:

- `/api/...`
- `/v1/...`, `/v2/...`
- `/auth/...`, `/oauth/...`, `/login`
- `/users/...`, `/profile/...`
- `/search`, `/feed`, `/config`, `/upload`

Record paths as static leads, not as verified endpoints.

## GraphQL Clues

GraphQL indicators include:

- `/graphql`
- `query`, `mutation`, `subscription`
- `__typename`
- Apollo-related symbols, classes, or strings.

## WebSocket Clues

WebSocket indicators include:

- `ws://` and `wss://`
- `websocket`
- SocketRocket or Starscream references.
- Paths containing `/ws`, `/socket`, `/socket.io`, or `/realtime`.

## Sensitive Data Handling

Do not extract or use credentials. Redact query parameter values with names such as `token`, `secret`, `key`, `password`, `session`, `auth`, or `credential`.
