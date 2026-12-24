import {useEffect, useState} from 'react';
import {isAxiosError} from 'axios';
import {api, postAuth} from './api';

type ApiEndpoint = {
  id: string;
  method: 'GET' | 'POST';
  path: string;
  summary: string;
  auth: 'Public' | 'Access token' | 'Refresh cookie';
  body?: string;
  encrypted?: boolean;
};

type ApiResult = {
  status: number | null;
  duration: number;
  data: unknown;
  networkError?: boolean;
};

const endpoints: ApiEndpoint[] = [
  {id:'health',method:'GET',path:'/api/health',summary:'Check whether the API is running.',auth:'Public'},
  {id:'public-key',method:'GET',path:'/api/crypto/public-key',summary:'Get the payload-encryption public key.',auth:'Public'},
  {id:'register',method:'POST',path:'/api/auth/register',summary:'Create a standard user account.',auth:'Public',encrypted:true,body:JSON.stringify({fullName:'Test User',username:'new-test-user',email:'new-test-user@example.com',password:'ReplaceWithStrongPassword123!'},null,2)},
  {id:'login',method:'POST',path:'/api/auth/login',summary:'Sign in and create a refresh session.',auth:'Public',encrypted:true,body:JSON.stringify({identifier:'username-or-email',password:'your-password'},null,2)},
  {id:'refresh',method:'POST',path:'/api/auth/refresh',summary:'Rotate the refresh-token cookie.',auth:'Refresh cookie'},
  {id:'logout',method:'POST',path:'/api/auth/logout',summary:'Revoke the current refresh session.',auth:'Refresh cookie'},
  {id:'me',method:'GET',path:'/api/auth/me',summary:'Get the current authenticated user.',auth:'Access token'},
  {id:'forgot-password',method:'POST',path:'/api/auth/forgot-password',summary:'Request password-reset instructions.',auth:'Public',body:JSON.stringify({email:'user@example.com'},null,2)},
  {id:'reset-password',method:'POST',path:'/api/auth/reset-password',summary:'Reset a password (delivery is not configured).',auth:'Public',body:JSON.stringify({token:'reset-token',password:'ReplaceWithStrongPassword123!'},null,2)}
];

export default function ApiExplorer() {
  const [selectedId,setSelectedId]=useState(endpoints[0].id);
  const selected=endpoints.find(endpoint=>endpoint.id===selectedId) ?? endpoints[0];
  const [bodyText,setBodyText]=useState(selected.body ?? '');
  const [loading,setLoading]=useState(false);
  const [requestError,setRequestError]=useState('');
  const [result,setResult]=useState<ApiResult|null>(null);

  useEffect(()=>{
    setBodyText(selected.body ?? '');
    setRequestError('');
    setResult(null);
  },[selected.id]);

  async function sendRequest() {
    let data: unknown;
    if(selected.body !== undefined) {
      try {
        data=JSON.parse(bodyText) as unknown;
      } catch {
        setRequestError('Request body must be valid JSON.');
        return;
      }
    }

    setRequestError('');
    setResult(null);
    setLoading(true);
    const startedAt=performance.now();
    try {
      const response=selected.encrypted
        ? await postAuth(selected.path,data)
        : await api.request({method:selected.method,url:selected.path,data});
      setResult({status:response.status,duration:Math.round(performance.now()-startedAt),data:response.data});
    } catch(error: unknown) {
      const duration=Math.round(performance.now()-startedAt);
      if(isAxiosError(error)) {
        setResult({
          status:error.response?.status ?? null,
          duration,
          data:error.response?.data ?? {message:error.message},
          networkError:!error.response
        });
      } else {
        setResult({
          status:null,
          duration,
          data:{message:error instanceof Error?error.message:'Unexpected request error'},
          networkError:true
        });
      }
    } finally {
      setLoading(false);
    }
  }

  return <section className="api-explorer">
    <header className="api-explorer-header">
      <div><p className="eyebrow">ADMIN TOOLS</p><h2>REST API explorer</h2><p className="muted">Inspect and send requests to the available API endpoints.</p></div>
      <span className="api-count">{endpoints.length} endpoints</span>
    </header>
    <div className="api-explorer-grid">
      <nav className="endpoint-list" aria-label="REST API endpoints">
        {endpoints.map(endpoint=><button
          key={endpoint.id}
          type="button"
          className={`endpoint-item${selected.id===endpoint.id?' selected':''}`}
          onClick={()=>setSelectedId(endpoint.id)}
          aria-pressed={selected.id===endpoint.id}>
          <span className={`method method-${endpoint.method.toLowerCase()}`}>{endpoint.method}</span>
          <span className="endpoint-path">{endpoint.path}</span>
        </button>)}
      </nav>
      <section className="endpoint-detail" aria-live="polite">
        <div className="endpoint-heading">
          <div><span className={`method method-${selected.method.toLowerCase()}`}>{selected.method}</span><code>{selected.path}</code></div>
          <span className="auth-badge">{selected.auth}</span>
        </div>
        <p className="endpoint-summary">{selected.summary}</p>
        {selected.body!==undefined&&<div className="request-body">
          <label htmlFor="api-request-body">Request body (JSON)</label>
          <textarea id="api-request-body" spellCheck={false} value={bodyText} onChange={event=>setBodyText(event.target.value)}/>
        </div>}
        {requestError&&<div className="error" role="alert">{requestError}</div>}
        <button className="primary send-request" type="button" onClick={sendRequest} disabled={loading}>
          {loading ? <><span className="button-spinner"/> Sending…</> : 'Send request'}
        </button>
        {result&&<div className="api-response">
          <div className="response-heading"><strong>Response</strong><span className={result.status!==null&&result.status<400?'response-ok':'response-error'}>{result.status===null?'Network error':`HTTP ${result.status}`}</span><small>{result.duration} ms</small></div>
          <pre>{JSON.stringify(result.data,null,2) ?? String(result.data)}</pre>
        </div>}
      </section>
    </div>
    <p className="api-note">Requests use your current session where required. Registration, login, refresh, and logout can change database or session state.</p>
  </section>;
}
