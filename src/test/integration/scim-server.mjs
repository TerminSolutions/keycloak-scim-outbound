// Synthetic SCIM endpoint for the isolated Keycloak integration suite, not a production server.
import http from 'node:http';
import { randomUUID } from 'node:crypto';

const core = 'urn:ietf:params:scim:schemas:core:2.0:';
const messages = 'urn:ietf:params:scim:api:messages:2.0:';
const databases = { passbolt: { Users: {}, Groups: {} }, generic: { Users: {}, Groups: {} } };
const failures = { passbolt: 0, generic: 0 };
const postFailures = { passbolt: 0, generic: 0 };
const operations = [];
const json = (response, status, value) => {
  response.writeHead(status, { 'Content-Type': 'application/scim+json' });
  response.end(value === undefined ? undefined : JSON.stringify(value));
};
const attributes = type => {
  // Common externalId is intentionally not listed, as in RFC 7643's resource schema examples.
  const names = type === 'User' ? ['userName', 'active', 'name', 'emails'] : ['displayName', 'members'];
  return names.map(name => ({ name, mutability: 'readWrite', ...(name === 'name' ? { subAttributes: [{ name: 'givenName' }, { name: 'familyName' }] } : {}),
    ...(name === 'members' ? { subAttributes: [{ name: 'value', mutability: 'immutable' }] } : {}),
    ...(name === 'emails' ? { subAttributes: [{ name: 'value' }, { name: 'type' }, { name: 'primary' }] } : {}) }));
};
function apply(resource, operation, provider) {
  const { path, value, op } = operation;
  if (provider === 'passbolt' && path.startsWith('emails')) throw new Error('mutability');
  if (path === 'members') {
    resource.members ??= [];
    for (const member of value) if (!resource.members.some(m => m.value === member.value)) resource.members.push(member);
  } else if (path.startsWith('members[')) {
    const match = path.match(/^members\[value eq ("(?:[^"\\]|\\.)*")\]$/);
    if (!match || op !== 'remove') throw new Error('invalidPath');
    resource.members = (resource.members ?? []).filter(m => m.value !== JSON.parse(match[1]));
  } else if (path.startsWith('emails[')) {
    const match = path.match(/^emails\[value eq ("(?:[^"\\]|\\.)*")\]\.value$/);
    if (!match) throw new Error('invalidPath');
    const email = (resource.emails ?? []).find(e => e.value === JSON.parse(match[1]));
    if (!email) throw new Error('noTarget');
    email.value = value;
  } else if (path === 'emails' && op === 'add') {
    resource.emails = [...(resource.emails ?? []), ...value];
  } else if (path.includes('.')) {
    const [parent, child] = path.split('.'); resource[parent] ??= {}; resource[parent][child] = value;
  } else resource[path] = value;
}
http.createServer(async (request, response) => {
  let body = '';
  for await (const chunk of request) body += chunk;
  try {
    const url = new URL(request.url, 'http://localhost');
    if (url.pathname === '/_state') return json(response, 200, { databases, operations });
    if (url.pathname === '/_control' && request.method === 'POST') {
      const input = JSON.parse(body); failures[input.provider] = input.status ?? 0; postFailures[input.provider] = input.postStatus ?? 0;
      return json(response, 200, {});
    }
    const [provider, type, encodedId] = url.pathname.split('/').filter(Boolean);
    const id = encodedId ? decodeURIComponent(encodedId) : null;
    const db = databases[provider];
    if (!db) return json(response, 404, {});
    if (request.headers.authorization !== 'Bearer test-token') return json(response, 401, {});
    if (request.method === 'GET' && failures[provider]) return json(response, failures[provider], { schemas: [messages + 'Error'] });
    if (type === 'Schemas') {
      const kind = id.endsWith(':User') ? 'User' : 'Group';
      return json(response, 200, { id: core + kind, attributes: attributes(kind) });
    }
    if (!['Users', 'Groups'].includes(type) || provider === 'passbolt' && type === 'Groups') return json(response, 404, {});
    if (request.method === 'GET' && !id) {
      const filter = url.searchParams.get('filter');
      const match = filter?.match(/^(externalId|userName|displayName) eq ("(?:[^"\\]|\\.)*")$/);
      if (!match) return json(response, 400, { scimType: 'invalidFilter' });
      if (provider === 'passbolt' && match[1] !== 'userName') return json(response, 500, { detail: 'unsupported filter' });
      const expected = JSON.parse(match[2]);
      const Resources = Object.values(db[type]).filter(r => match[1] === 'externalId' ? r[match[1]] === expected : r[match[1]]?.toLowerCase() === expected.toLowerCase());
      return json(response, 200, { schemas: [messages + 'ListResponse'], totalResults: Resources.length, Resources });
    }
    if (request.method === 'GET') return db[type][id] ? json(response, 200, db[type][id]) : json(response, 404, {});
    operations.push({ provider, type, method: request.method, id });
    if (request.method === 'POST') {
      const input = JSON.parse(body);
      if (type === 'Users' && Object.values(db.Users).some(u => u.userName.toLowerCase() === input.userName.toLowerCase())) return json(response, 409, {});
      const value = { ...input, id: randomUUID() }; db[type][value.id] = value;
      if (postFailures[provider]) {
        // Commit creation but hide the response; block reads until the harness changes source state.
        failures[provider] = 503; return json(response, postFailures[provider], {});
      }
      return json(response, 201, value);
    }
    if (!db[type][id]) return json(response, 404, {});
    if (request.method === 'DELETE') { delete db[type][id]; return json(response, 204); }
    if (request.method === 'PATCH') {
      const copy = structuredClone(db[type][id]);
      for (const operation of JSON.parse(body).Operations) apply(copy, operation, provider);
      db[type][id] = copy; return json(response, 200, copy);
    }
    return json(response, 405, {});
  } catch (error) { return json(response, 400, { scimType: error.message }); }
}).listen(8090, '0.0.0.0');
