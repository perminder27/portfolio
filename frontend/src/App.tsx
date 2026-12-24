import {useEffect,useState,FormEvent} from 'react';
import {Link,useNavigate,useLocation} from 'react-router-dom';
import {api,postAuth,setAccessToken} from './api';
import ApiExplorer from './ApiExplorer';

type User={id:number;username:string;email:string;role:string};
export default function App(){
  const [identifier,setIdentifier]=useState(''),[password,setPassword]=useState(''),[fullName,setFullName]=useState(''),[username,setUsername]=useState('');
  const [show,setShow]=useState(false),[loading,setLoading]=useState(false),[error,setError]=useState(''),[notice,setNotice]=useState('');
  const [user,setUser]=useState<User|null>(null),[checking,setChecking]=useState(true);
  const navigate=useNavigate(), location=useLocation(), path=location.pathname;
  useEffect(()=>{api.post('/api/auth/refresh').then(r=>{setAccessToken(r.data.accessToken);return api.get('/api/auth/me');})
    .then(r=>setUser(r.data.user)).catch(()=>setUser(null)).finally(()=>setChecking(false));},[]);
  async function login(e:FormEvent){e.preventDefault();setError('');if(!identifier.trim()||!password){setError('Enter your username/email and password.');return;}
    setLoading(true);try{const r=await postAuth('/api/auth/login',{identifier:identifier.trim(),password});setAccessToken(r.data.accessToken);setUser(r.data.user);setPassword('');}
    catch(err:any){setError(err.response?.data?.message||'Unable to sign in. Please try again.');}finally{setLoading(false);}}
  async function register(e:FormEvent){e.preventDefault();setError('');setNotice('');setLoading(true);
    try{await postAuth('/api/auth/register',{fullName,username,email:identifier,password});setNotice('Registration successful. You can now sign in.');setPassword('');}
    catch(err:any){setError(err.response?.data?.message||'Registration failed.');}finally{setLoading(false);}}
  async function forgot(e:FormEvent){e.preventDefault();setError('');setNotice('If the account exists, password reset instructions will be sent.');}
  async function logout(){try{await api.post('/api/auth/logout');}finally{setAccessToken(null);setUser(null);navigate('/');}}
  if(checking)return <main className="center"><div className="loader"/></main>;
  if(user)return <main className={user.role==='Admin'?'admin-shell':'shell'}>
    <section className="dashboard card"><div className="brand-mark">S</div><p className="eyebrow">SECURE PORTAL</p><h1>Welcome back, {user.username}</h1><p className="muted">You are signed in to your account.</p><div className="profile"><div><small>EMAIL</small><strong>{user.email}</strong></div><div><small>ROLE</small><strong>{user.role}</strong></div></div><button className="primary" onClick={logout}>Sign out</button></section>
    {user.role==='Admin'&&<ApiExplorer/>}
  </main>;
  const isRegister=path==='/register',isForgot=path==='/forgot';
  return <main className="shell"><section className="visual"><div className="visual-content"><div className="brand-mark">S</div><p className="eyebrow">YOUR WORKSPACE, PROTECTED</p><h1>One secure place<br/>to move forward.</h1><p className="visual-copy">Sign in to access your workspace with confidence.</p><div className="visual-foot"><span className="pulse"/> Secure authentication · Privacy-first access</div></div></section>
  <section className="form-side"><div className="form-wrap"><div className="mobile-brand"><div className="brand-mark">S</div><span>Secure Portal</span></div>
  <p className="eyebrow">{isRegister?'GET STARTED':isForgot?'ACCOUNT RECOVERY':'WELCOME BACK'}</p><h2>{isRegister?'Create your account':isForgot?'Reset your password':'Sign in to your account'}</h2><p className="muted">{isRegister?'Enter your details to create an account.':isForgot?'Enter your email address and we will guide you through recovery.':'Enter your details to continue.'}</p>
  <form onSubmit={isRegister?register:isForgot?forgot:login}>
    {isRegister&&<><label htmlFor="fullName">Full name</label><input id="fullName" value={fullName} onChange={e=>setFullName(e.target.value)} autoComplete="name" required/><label htmlFor="username">Username</label><input id="username" value={username} onChange={e=>setUsername(e.target.value)} autoComplete="username" required/></>}
    <label htmlFor="identifier">{isForgot?'Email address':'Email or username'}</label><input id="identifier" autoComplete="username" value={identifier} onChange={e=>setIdentifier(e.target.value)} placeholder="you@example.com" required/>
    {!isForgot&&<><div className="password-label"><label htmlFor="password">Password</label>{!isRegister&&<Link to="/forgot">Forgot password?</Link>}</div><div className="password-wrap"><input id="password" type={show?'text':'password'} autoComplete={isRegister?'new-password':'current-password'} value={password} onChange={e=>setPassword(e.target.value)} placeholder={isRegister?'At least 12 characters':'Enter your password'} minLength={isRegister?12:1} required/><button type="button" className="toggle" onClick={()=>setShow(!show)}>{show?'Hide':'Show'}</button></div></>}
    {error&&<div className="error" role="alert">{error}</div>}{notice&&<div className="notice" role="status">{notice}</div>}
    <button className="primary" disabled={loading}>{loading?<><span className="button-spinner"/> Please wait…</>:isRegister?'Create account':isForgot?'Send instructions':'Sign in'}</button>
  </form>
  <p className="signup">{isRegister?'Already registered?':isForgot?'Remembered your password?':'New here?'} <Link to={isRegister||isForgot?'/':'/register'}>{isRegister||isForgot?'Sign in':'Create an account'}</Link></p>
  <p className="legal">Protected connection · Your credentials are never stored in the browser.</p></div></section></main>;
}
