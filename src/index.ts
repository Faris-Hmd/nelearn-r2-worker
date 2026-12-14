interface Env {
  SUPABASE_URL: string;
  SUPABASE_ANON_KEY: string;
  SUBMISSIONS_BUCKET: R2Bucket;
  PUBLIC_BUCKET: R2Bucket;
}

const CORS_HEADERS: Record<string, string> = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, content-type, x-client-info, apikey',
  'Access-Control-Allow-Methods': 'GET, PUT, HEAD, DELETE, OPTIONS',
  'Access-Control-Expose-Headers': 'Content-Length, Content-Type, ETag',
};

const BLOCKED_EXT = new Set([
  'exe', 'apk', 'sh', 'bat', 'cmd', 'msi', 'js', 'mjs', 'cjs', 'ts',
  'html', 'htm', 'svg', 'php', 'py', 'ps1', 'vbs', 'jar', 'dll', 'so', 'dmg',
]);

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...CORS_HEADERS, 'Content-Type': 'application/json' },
  });
}

function getExt(name: string): string {
  const parts = name.trim().split('.');
  return parts.length >= 2 ? parts[parts.length - 1].toLowerCase() : '';
}

function expandAllowed(list: string[]): Set<string> {
  const out = new Set<string>();
  for (const raw of list ?? []) {
    const item = String(raw).trim().toLowerCase().replace(/^\./, '');
    if (item === 'image' || item === 'images') {
      out.add('jpg');
      out.add('jpeg');
      out.add('png');
      out.add('webp');
    } else if (item === 'word' || item === 'doc' || item === 'docx') {
      out.add('doc');
      out.add('docx');
    } else if (item) {
      out.add(item);
    }
  }
  return out;
}

async function supabaseGet<T>(env: Env, authHeader: string, pathAndQuery: string): Promise<T | null> {
  const res = await fetch(`${env.SUPABASE_URL}${pathAndQuery}`, {
    headers: {
      apikey: env.SUPABASE_ANON_KEY,
      Authorization: authHeader,
    },
  });
  if (!res.ok) return null;
  return (await res.json()) as T;
}

async function getAuthUser(env: Env, authHeader: string): Promise<{ id: string } | null> {
  const res = await fetch(`${env.SUPABASE_URL}/auth/v1/user`, {
    headers: {
      apikey: env.SUPABASE_ANON_KEY,
      Authorization: authHeader,
    },
  });
  if (!res.ok) return null;
  return (await res.json()) as { id: string };
}

async function authorizeOwnerPrefix(
  env: Env,
  authHeader: string,
  userId: string,
  key: string,
): Promise<boolean> {
  if (!key || key.includes('..') || !key.startsWith('submissions/')) return false;
  const students = await supabaseGet<Array<{ student_id: string }>>(
    env,
    authHeader,
    `/rest/v1/students?auth_user_id=eq.${encodeURIComponent(userId)}&status=eq.active&select=student_id`,
  );
  const studentId = students?.[0]?.student_id;
  if (!studentId) return false;

  if (key.includes(`/student_${studentId}/`)) return true;

  const memberships = await supabaseGet<Array<{ group_id: number }>>(
    env,
    authHeader,
    `/rest/v1/homework_group_members?student_id=eq.${encodeURIComponent(studentId)}&select=group_id`,
  );
  return (memberships ?? []).some((m) => key.includes(`/group_${m.group_id}/`));
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (request.method === 'OPTIONS') {
      return new Response('ok', { headers: CORS_HEADERS });
    }

    const authHeader = request.headers.get('Authorization');
    if (!authHeader?.startsWith('Bearer ')) {
      return json({ error: 'Missing authorization header' }, 401);
    }

    const user = await getAuthUser(env, authHeader);
    if (!user?.id) {
      return json({ error: 'Unauthorized' }, 401);
    }

    const url = new URL(request.url);

    // 1. Doctor/Admin uploads HW prompt attachment to public bucket (neelain-courses)
    if (url.pathname === '/prompt' && request.method === 'PUT') {
      const courseId = Number(url.searchParams.get('course_id') ?? 0);
      const key = (url.searchParams.get('key') ?? '').trim();
      if (!courseId || !key || key.includes('..') || !key.startsWith('courses/')) {
        return json({ error: 'Invalid course_id or key' }, 400);
      }

      const ext = getExt(key);
      if (!ext || BLOCKED_EXT.has(ext)) {
        return json({ error: 'Blocked file extension' }, 400);
      }

      const admins = await supabaseGet<Array<{ auth_user_id: string }>>(
        env,
        authHeader,
        `/rest/v1/admins?auth_user_id=eq.${encodeURIComponent(user.id)}&select=auth_user_id`,
      );
      let allowed = Boolean(admins?.length);

      if (!allowed) {
        const docs = await supabaseGet<Array<{ id: number }>>(
          env,
          authHeader,
          `/rest/v1/doctors?auth_user_id=eq.${encodeURIComponent(user.id)}&is_active=eq.true&select=id`,
        );
        const docId = docs?.[0]?.id;
        if (docId) {
          const cd = await supabaseGet<Array<{ course_id: number }>>(
            env,
            authHeader,
            `/rest/v1/course_doctors?doctor_id=eq.${docId}&course_id=eq.${courseId}&select=course_id`,
          );
          if (cd?.length) allowed = true;
        }
      }

      if (!allowed) return json({ error: 'Forbidden' }, 403);

      const buf = await request.arrayBuffer();
      if (buf.byteLength <= 0 || buf.byteLength > 25 * 1024 * 1024) {
        return json({ error: 'File size must be between 1 byte and 25 MB' }, 413);
      }

      const contentType = request.headers.get('Content-Type') || 'application/octet-stream';
      await env.PUBLIC_BUCKET.put(key, buf, { httpMetadata: { contentType } });
      return json({ ok: true, key, size: buf.byteLength });
    }

    // 2. Student uploads submission to private bucket (nilearn-submissions)
    if (url.pathname === '/submission' && request.method === 'PUT') {
      const homeworkId = Number(url.searchParams.get('homework_id') ?? 0);
      const key = (url.searchParams.get('key') ?? '').trim();
      if (!homeworkId || !key || key.includes('..') || !key.startsWith('submissions/')) {
        return json({ error: 'Invalid homework_id or key' }, 400);
      }

      const okOwner = await authorizeOwnerPrefix(env, authHeader, user.id, key);
      if (!okOwner) return json({ error: 'Forbidden: invalid student/team key' }, 403);

      const hws = await supabaseGet<
        Array<{
          id: number;
          status: string;
          due_at: string;
          allow_late: boolean;
          allowed_extensions: string[];
          max_size_mb: number;
        }>
      >(env, authHeader, `/rest/v1/homeworks?id=eq.${homeworkId}&select=id,status,due_at,allow_late,allowed_extensions,max_size_mb`);

      const hw = hws?.[0];
      if (!hw || hw.status !== 'published') {
        return json({ error: 'Homework not found or closed' }, 404);
      }
      if (Date.now() > new Date(hw.due_at).getTime() && !hw.allow_late) {
        return json({ error: 'Submission deadline has passed' }, 403);
      }

      const ext = getExt(key);
      const allowedExts = expandAllowed(hw.allowed_extensions);
      if (!ext || BLOCKED_EXT.has(ext) || !allowedExts.has(ext)) {
        return json({ error: 'File extension not allowed for this homework' }, 400);
      }

      const buf = await request.arrayBuffer();
      const maxBytes = Math.min(20, Number(hw.max_size_mb) || 5) * 1024 * 1024;
      if (buf.byteLength <= 0 || buf.byteLength > maxBytes) {
        return json({ error: `File exceeds ${Math.min(20, hw.max_size_mb)} MB limit` }, 413);
      }

      const contentType = request.headers.get('Content-Type') || 'application/octet-stream';
      await env.SUBMISSIONS_BUCKET.put(key, buf, { httpMetadata: { contentType } });
      return json({ ok: true, key, size: buf.byteLength });
    }

    // 3. Download / preview submission (enforces Supabase RLS on homework_submissions)
    if (url.pathname === '/submission' && request.method === 'GET') {
      const submissionId = Number(url.searchParams.get('submission_id') ?? 0);
      if (!submissionId) return json({ error: 'submission_id required' }, 400);

      const subs = await supabaseGet<
        Array<{
          id: number;
          r2_key: string;
          original_filename: string;
          mime_type: string;
          file_expires_at: string | null;
        }>
      >(
        env,
        authHeader,
        `/rest/v1/homework_submissions?id=eq.${submissionId}&select=id,r2_key,original_filename,mime_type,file_expires_at`,
      );

      const sub = subs?.[0];
      if (!sub) return json({ error: 'Submission not found or forbidden' }, 404);

      if (sub.file_expires_at && new Date(sub.file_expires_at).getTime() < Date.now()) {
        return json({ error: 'File archived after 6 months' }, 410);
      }

      const obj = await env.SUBMISSIONS_BUCKET.get(sub.r2_key);
      if (!obj) return json({ error: 'File missing in storage' }, 404);

      const headers = new Headers(CORS_HEADERS);
      headers.set('Content-Type', sub.mime_type || obj.httpMetadata?.contentType || 'application/octet-stream');
      headers.set('Content-Length', String(obj.size));
      headers.set(
        'Content-Disposition',
        `inline; filename*=UTF-8''${encodeURIComponent(sub.original_filename)}`,
      );
      return new Response(obj.body, { status: 200, headers });
    }

    // 4. HEAD / DELETE submission object (for confirm & cleanup of replaced uploads)
    if (url.pathname === '/submission-object') {
      const key = (url.searchParams.get('key') ?? '').trim();
      const okOwner = await authorizeOwnerPrefix(env, authHeader, user.id, key);
      if (!okOwner) return json({ error: 'Forbidden' }, 403);

      if (request.method === 'HEAD') {
        const head = await env.SUBMISSIONS_BUCKET.head(key);
        if (!head) return new Response(null, { status: 404, headers: CORS_HEADERS });
        return new Response(null, {
          status: 200,
          headers: {
            ...CORS_HEADERS,
            'Content-Length': String(head.size),
            'Content-Type': head.httpMetadata?.contentType || 'application/octet-stream',
          },
        });
      }

      if (request.method === 'DELETE') {
        await env.SUBMISSIONS_BUCKET.delete(key);
        return json({ ok: true });
      }
    }

    return json({ error: 'Not found' }, 404);
  },
};
