import {useEffect, useState, useRef} from "react";
import {Navigate, NavLink, Route, Routes, useNavigate} from "react-router-dom";
import {
  Activity, ArrowRight, Award, Bell, ChevronDown, ChevronRight, CircleHelp,
  FileCheck2, FileText, Gauge, LayoutDashboard, LogOut, Menu, Rocket, Shield,
  ShieldCheck, Target, Users, X, Zap, Lock, Unlock, AlertCircle, CheckCircle,
  ExternalLink
} from "lucide-react";
import {isSupabaseConfigured, supabase} from "./lib/supabase";

type Role = "admin" | "judge" | "team_leader" | "participant";
type RoleRow = {role: Role};
type Profile = {email: string; full_name: string | null};
const roleLabel: Record<Role, string> = {
  admin: "Organizer",
  judge: "Judge",
  team_leader: "Team leader",
  participant: "Participant"
};

// ============ Types ============
type ProblemStatement = {
  id: string;
  code: string;
  track: string;
  domain: string;
  title: string;
  phase1_friction: string;
  phase1_challenge: string;
  datasets: string[];
  tier2_constraints: string;
  tier2_live_test_harness: string;
  claimed_by_team_id: string | null;
  claimed_at: string | null;
};

type Team = {
  id: string;
  name: string;
  leader_user_id: string | null;
  is_qualified_phase2: boolean;
};

type EventControl = {
  id: number;
  is_live: boolean;
  current_phase: "closed" | "lock_open" | "phase1" | "phase1_review" | "phase2";
  event_started_at: string | null;
  problem_lock_deadline_at: string | null;
  phase2_deadline_at: string | null;
};

type ClaimEvent = {
  problem_id: string;
  code: string;
  claimed_by_team_id: string | null;
  team_name: string | null;
  claimed_at: string | null;
};

// ============ Login ============
function Login() {
  const nav = useNavigate();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [reset, setReset] = useState(false);
  const [notice, setNotice] = useState("");

  useEffect(() => {
    if (!supabase) return;
    supabase.auth.getSession().then(({data}) => {
      if (data.session) nav("/workspace", {replace: true});
    });
  }, [nav, supabase]);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (!supabase) return;
    setBusy(true);
    setError("");
    setNotice("");
    const result = reset
      ? await supabase.auth.resetPasswordForEmail(email.trim().toLowerCase())
      : await supabase.auth.signInWithPassword({email: email.trim().toLowerCase(), password});
    setBusy(false);
    if (result.error) {
      setError(reset ? result.error.message : "Email or password is incorrect.");
      return;
    }
    if (reset) {
      setNotice("If the account exists, password reset instructions have been sent.");
      return;
    }
    nav("/workspace", {replace: true});
  }

  return (
    <main className="login">
      <section className="hero">
        <div className="brand">
          <span className="brandIcon"><Rocket/></span> HACK<span>ORBITAL</span><small>2026</small>
        </div>
        <div className="kicker"><i/> EVENT OPERATIONS PLATFORM</div>
        <h1>Build boldly.<br/><em>Launch beyond.</em></h1>
        <p>One mission. Two phases. A new generation of ideas built under pressure.</p>
        <div className="stats">
          <div><b>02</b><small>EVALUATION PHASES</small></div>
          <div><b>60m</b><small>PROBLEM LOCK WINDOW</small></div>
          <div><b>04h</b><small>PHASE 1 SPRINT</small></div>
        </div>
        <div className="rings"><div/><div/><span><Rocket/></span></div>
        <footer>INDIAN INSTITUTE OF SPACE SCIENCE & TECHNOLOGY · THIRUVANANTHAPURAM</footer>
      </section>
      <section className="auth">
        <div className="secure"><span>SECURE ACCESS</span><ShieldCheck/></div>
        <div className="authHeading">
          <span className="authIcon"><Shield/></span>
          <h2>{reset ? "Reset password" : "Welcome back"}</h2>
          <p>{reset ? "Enter your registered email to receive reset instructions." : "Sign in with your registered account to enter your workspace."}</p>
        </div>
        {!isSupabaseConfigured && (
          <div className="alert"><b>Backend not connected yet</b><span>Set the two VITE variables from .env.example after creating your Supabase project.</span></div>
        )}
        <form onSubmit={submit}>
          <label htmlFor="email">Registered email / username</label>
          <input id="email" autoComplete="username" value={email} onChange={e => setEmail(e.target.value)} placeholder="you@example.com" required/>
          {!reset && (
            <>
              <label htmlFor="password">Password</label>
              <input id="password" type="password" autoComplete="current-password" value={password} onChange={e => setPassword(e.target.value)} placeholder="Enter your password" required/>
              <button type="button" className="forgot" onClick={() => setReset(true)}>Forgot password?</button>
            </>
          )}
          {error && <div className="error">{error}</div>}
          {notice && <div className="notice">{notice}</div>}
          <button className="primary" disabled={busy || !isSupabaseConfigured}>
            {busy ? "Please wait…" : reset ? "Send reset link" : "Enter workspace"}
            <ArrowRight size={17}/>
          </button>
        </form>
        <div className="authFoot">ACCESS IS RESTRICTED TO REGISTERED PARTICIPANTS<br/>Need help? Contact event organizers.</div>
        {reset && <button className="back" onClick={() => {setReset(false); setError(""); setNotice("")}}>← Back to login</button>}
      </section>
    </main>
  );
}

// ============ Guard ============
function Guard({children, roles}: {children: React.ReactNode; roles?: Role[]}) {
  const [state, setState] = useState<"wait" | "ok" | "no">("wait");
  useEffect(() => {
    if (!supabase) { setState("no"); return; }
    let alive = true;
    supabase.auth.getSession().then(async ({data}) => {
      if (!alive) return;
      if (!data.session) { setState("no"); return; }
      const {data: rows, error} = await supabase!.from("user_roles").select("role").eq("user_id", data.session.user.id);
      if (!alive) return;
      const rs = (rows as RoleRow[] | null) ?? [];
      setState(!error && rs.some(r => !roles || (roles as readonly Role[]).includes(r.role)) ? "ok" : "no");
    });
    return () => { alive = false; };
  }, [roles, supabase]);
  if (state === "wait") return <div className="loading">Checking access…</div>;
  if (state === "no") return <Navigate to="/" replace/>;
  return <>{children}</>;
}

// ============ Shell ============
function Shell({children, title, description, active}: {children: React.ReactNode; title: string; description: string; active: string}) {
  const [mobile, setMobile] = useState(false);
  const [profile, setProfile] = useState<Profile | null>(null);
  const [role, setRole] = useState<Role | null>(null);
  const nav = useNavigate();

  useEffect(() => {
    if (!supabase) return;
    supabase.auth.getUser().then(async ({data}) => {
      if (!data.user) return;
      const [{data: p}, {data: r}] = await Promise.all([
        supabase!.from("profiles").select("email,full_name").eq("id", data.user.id).maybeSingle(),
        supabase!.from("user_roles").select("role").eq("user_id", data.user.id).maybeSingle()
      ]);
      setProfile(p as Profile | null);
      setRole((r as RoleRow | null)?.role ?? null);
    });
  }, []);

  const links = [
    {to: "/workspace", label: "Overview", icon: LayoutDashboard, roles: ["admin", "judge", "participant", "team_leader"] as const},
    {to: "/problems", label: "Problem pool", icon: Target, roles: ["team_leader", "participant"] as const},
    {to: "/submissions", label: "Submissions", icon: FileCheck2, roles: ["team_leader", "participant"] as const},
    {to: "/scores", label: "Scoreboards", icon: Award, roles: ["admin", "judge"] as const},
    {to: "/admin", label: "Organizer console", icon: Gauge, roles: ["admin"] as const}
  ] as const;

  async function logout() { await supabase?.auth.signOut(); nav("/", {replace: true}); }

  return (
    <div className="layout">
      <aside className={mobile ? "sidebar open" : "sidebar"}>
        <div className="sideBrand">
          <span className="brandIcon"><Rocket/></span>
          <div><b>HACKORBITAL</b><small>EVENT CONTROL / 2026</small></div>
          <button className="close" onClick={() => setMobile(false)}><X/></button>
        </div>
        <div className="workspaceTag"><i/> OPERATIONS WORKSPACE</div>
        <nav>
          {links.filter(l => !role || (l.roles as readonly Role[]).includes(role)).map(l => (
            <NavLink key={l.to} to={l.to} className={({isActive}) => isActive ? "nav active" : "nav"} onClick={() => setMobile(false)}>
              <l.icon size={17}/>{l.label}<ChevronRight className="navChevron" size={14}/>
            </NavLink>
          ))}
        </nav>
        <div className="sideBottom">
          <div className="help"><CircleHelp/><span><b>Need assistance?</b><small>Contact event organizers</small></span></div>
          <button className="logout" onClick={logout}><LogOut size={17}/>Sign out</button>
          <small>HACKORBITAL PLATFORM · V2.0</small>
        </div>
      </aside>
      <section className="main">
        <header>
          <button className="mobile" onClick={() => setMobile(true)}><Menu/></button>
          <div><small>WORKSPACE　›　{active.toUpperCase()}</small><h1>{title}</h1></div>
          <div className="user">
            <button aria-label="Notifications"><Bell/></button>
            <span className="avatar">{profile?.full_name?.[0] ?? profile?.email?.[0] ?? "U"}</span>
            <span>{profile?.full_name ?? profile?.email ?? "Account"}<small>{role ? roleLabel[role] : "Member"}</small></span>
            <ChevronDown size={14}/>
          </div>
        </header>
        <main><p className="description">{description}</p>{children}</main>
      </section>
    </div>
  );
}

// ============ Metric ============
function Metric({label, value, detail, icon: Icon}: {label: string; value: string; detail: string; icon: typeof Activity}) {
  return (
    <article className="metric">
      <div><span>{label}</span><Icon size={18}/></div>
      <b>{value}</b>
      <small>{detail}</small>
    </article>
  );
}

// ============ Workspace (Overview) ============
function Workspace() {
  const [event, setEvent] = useState<EventControl | null>(null);
  const [team, setTeam] = useState<Team | null>(null);
  const [claim, setClaim] = useState<{problem_id: string; problem_code: string} | null>(null);

  useEffect(() => {
    const sb = supabase;
    if (!sb) return;
    // Fetch event status
    sb.from("hackorbital_event_control").select("*").eq("id", 1).single().then(({data}) => {
      if (data) setEvent(data as EventControl);
    });
    // Fetch user's team
    sb.auth.getUser().then(async ({data}) => {
      if (!data.user) return;
      const {data: profile} = await sb.from("profiles").select("team_id").eq("id", data.user.id).maybeSingle();
      if (profile?.team_id) {
        const {data: teamData} = await sb.from("teams").select("*").eq("id", profile.team_id).maybeSingle();
        if (teamData) setTeam(teamData as Team);
        const {data: claimData} = await sb.from("problem_statement_claims").select("problem_id, problem_statements(code)").eq("team_id", profile.team_id).maybeSingle();
        if (claimData) setClaim({problem_id: claimData.problem_id, problem_code: (claimData as any).problem_statements?.code ?? ""});
      }
    });
    // Realtime for event control
    const channel = sb.channel("event-control").on("postgres_changes", {event: "*", schema: "public", table: "hackorbital_event_control"}, payload => {
      setEvent(payload.new as EventControl);
    }).subscribe();
    return () => { sb.removeChannel(channel); };
  }, [supabase]);

  const phaseLabel: Record<EventControl["current_phase"], string> = {
    closed: "Not started",
    lock_open: "Problem Lock (60 min)",
    phase1: "Phase 1 Sprint (4h)",
    phase1_review: "Phase 1 Review",
    phase2: "Phase 2 Build"
  };

  return (
    <Shell title="Mission overview" description="A live snapshot of your HackOrbital workspace." active="Overview">
      <section className="welcome">
        <div>
          <small>MISSION CONTROL</small>
          <h2>Welcome to the workspace.</h2>
          <p>Your event access, team status and next actions live here.</p>
        </div>
        <span><Rocket size={34}/></span>
      </section>
      <div className="metrics">
        <Metric label="EVENT STATUS" value={event?.is_live ? "LIVE" : "Awaiting start"} detail={event?.is_live ? "Event is running" : "Organizer controls the event"} icon={Activity}/>
        <Metric label="CURRENT PHASE" value={event ? phaseLabel[event.current_phase] : "Not started"} detail={event?.problem_lock_deadline_at && event.current_phase === "lock_open" ? `Lock closes ${new Date(event.problem_lock_deadline_at).toLocaleTimeString()}` : "Organizer advances phases"} icon={Zap}/>
        <Metric label="TEAM" value={team?.name ?? "Not assigned"} detail={team ? "Team assigned" : "Organizer assigns your team"} icon={Users}/>
        <Metric label="PROBLEM" value={claim?.problem_code ?? "Not locked"} detail={claim ? "Locked by your team leader" : "Lock opens when event goes live"} icon={Target}/>
      </div>
      <h2 className="sectionTitle">Quick actions</h2>
      <div className="tiles">
        <div><Target/><b>Problem pool</b><p>Review the brief and get ready for the team leader to lock a problem.</p></div>
        <div><FileCheck2/><b>Submission center</b><p>Upload deliverables when the organizer opens the relevant phase.</p></div>
        <div><Award/><b>Evaluation & results</b><p>Track judge evaluation and published results.</p></div>
      </div>
    </Shell>
  );
}

// ============ Problem Pool ============
function ProblemPool() {
  const [problems, setProblems] = useState<ProblemStatement[]>([]);
  const [claims, setClaims] = useState<ClaimEvent[]>([]);
  const [event, setEvent] = useState<EventControl | null>(null);
  const [userTeamId, setUserTeamId] = useState<string | null>(null);
  const [userRole, setUserRole] = useState<Role | null>(null);
  const [busyProblemId, setBusyProblemId] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  useEffect(() => {
    const sb = supabase!;
    let alive = true;

    async function load() {
      // Fetch problems
      const {data: ps} = await sb.from("problem_statements").select("*").order("code");
      if (alive && ps) setProblems(ps as ProblemStatement[]);

      // Fetch claim events for realtime status
      const {data: ce} = await sb.from("ps_claim_events").select("*");
      if (alive && ce) setClaims(ce as ClaimEvent[]);

      // Fetch event control
      const {data: ec} = await sb.from("hackorbital_event_control").select("*").eq("id", 1).single();
      if (alive && ec) setEvent(ec as EventControl);

      // Fetch user's team and role
      const {data: {user}} = await sb.auth.getUser();
      if (user) {
        const {data: profile} = await sb.from("profiles").select("team_id").eq("id", user.id).maybeSingle();
        if (profile?.team_id) setUserTeamId(profile.team_id);
        const {data: roles} = await sb.from("user_roles").select("role").eq("user_id", user.id);
        if (roles?.[0]) setUserRole(roles[0].role as Role);
      }
    }
    load();

    // Realtime subscriptions
    const problemsChannel = sb.channel("problems").on("postgres_changes", {event: "*", schema: "public", table: "problem_statements"}, payload => {
      setProblems(prev => {
        const oldId = (payload.old as ProblemStatement | null)?.id;
        const newData = payload.new as ProblemStatement | null;
        const idx = prev.findIndex(p => p.id === oldId);
        if (payload.eventType === "DELETE") return prev.filter(p => p.id !== oldId);
        if (idx >= 0 && newData) { const next = [...prev]; next[idx] = newData; return next; }
        if (newData) return [...prev, newData];
        return prev;
      });
    }).subscribe();

    const claimsChannel = sb.channel("claims").on("postgres_changes", {event: "*", schema: "public", table: "ps_claim_events"}, payload => {
      setClaims(prev => {
        const oldId = (payload.old as ClaimEvent | null)?.problem_id;
        const newData = payload.new as ClaimEvent | null;
        const idx = prev.findIndex(c => c.problem_id === oldId);
        if (payload.eventType === "DELETE") return prev.filter(c => c.problem_id !== oldId);
        if (idx >= 0 && newData) { const next = [...prev]; next[idx] = newData; return next; }
        if (newData) return [...prev, newData];
        return prev;
      });
    }).subscribe();

    const eventChannel = sb.channel("event").on("postgres_changes", {event: "*", schema: "public", table: "hackorbital_event_control"}, payload => {
      setEvent(payload.new as EventControl);
    }).subscribe();

    return () => {
      alive = false;
      sb.removeChannel(problemsChannel);
      sb.removeChannel(claimsChannel);
      sb.removeChannel(eventChannel);
    };
  }, [supabase]);

  const canLock = event?.is_live && event?.current_phase === "lock_open" && userRole === "team_leader" && userTeamId;
  const userClaim = claims.find(c => c.claimed_by_team_id === userTeamId);
  const lockDeadline = event?.problem_lock_deadline_at ? new Date(event.problem_lock_deadline_at).getTime() : null;
  const timeLeft = lockDeadline && Date.now() < lockDeadline ? lockDeadline - Date.now() : 0;

  async function handleLock(problemId: string) {
    if (!userTeamId || !supabase) return;
    setBusyProblemId(problemId);
    setError("");
    setSuccess("");
    const {error: rpcError} = await supabase!.rpc("lock_problem_statement", {p_problem_id: problemId, p_team_id: userTeamId});
    setBusyProblemId(null);
    if (rpcError) {
      setError(rpcError.message);
    } else {
      setSuccess("Problem locked! Your 4-hour Phase 1 timer has started.");
    }
  }

  function formatTime(ms: number) {
    const m = Math.floor(ms / 60000);
    const s = Math.floor((ms % 60000) / 1000);
    return `${m}:${s.toString().padStart(2, "0")}`;
  }

  return (
    <Shell title="Problem pool" description="Problem statements, tracks and team locking status." active="Problem pool">
      {event?.current_phase === "lock_open" && lockDeadline && (
        <div className="alert" style={{borderColor: timeLeft < 300000 ? "#ff6c7944" : "var(--cyan)", background: timeLeft < 300000 ? "#ff6c7916" : "#63e6df16"}}>
          <b>LOCK WINDOW OPEN</b>
          <span>Closes in <b>{formatTime(timeLeft)}</b> — Team leaders must lock a problem before the deadline.</span>
        </div>
      )}
      {event?.current_phase !== "lock_open" && event?.is_live && (
        <div className="alert"><b>LOCK WINDOW CLOSED</b><span>Problem locking is no longer available. Auto-assignment has been applied.</span></div>
      )}
      {!event?.is_live && <div className="alert"><b>EVENT NOT STARTED</b><span>Problem pool will be accessible once the organizer launches the event.</span></div>}

      {error && <div className="error">{error}</div>}
      {success && <div className="notice">{success}</div>}

      <div className="problem-grid">
        {problems.map(problem => {
          const claim = claims.find(c => c.problem_id === problem.id);
          const isClaimedByUser = claim?.claimed_by_team_id === userTeamId;
          const claimedByOther = claim?.claimed_by_team_id && !isClaimedByUser;
          const claimCount = claims.filter(c => c.problem_id === problem.id && c.claimed_by_team_id).length;
          const isFull = claimCount >= 2;

          return (
            <article key={problem.id} className={`problem-card ${isClaimedByUser ? "mine" : ""} ${claimedByOther ? "taken" : ""} ${isFull ? "full" : ""}`}>
              <header>
                <span className="problem-code">{problem.code}</span>
                <span className="problem-track">{problem.track}</span>
              </header>
              <h3>{problem.title}</h3>
              <p className="problem-domain">{problem.domain}</p>

              <div className="problem-details">
                <div className="detail">
                  <b>Friction:</b> {problem.phase1_friction}
                </div>
                <div className="detail">
                  <b>Challenge:</b> {problem.phase1_challenge}
                </div>
                <div className="detail">
                  <b>Datasets:</b> {problem.datasets.join(", ") || "—"}
                </div>
              </div>

              <footer className="problem-footer">
                <div className="claim-status">
                  {isClaimedByUser && <><CheckCircle size={14}/><span>Locked by your team</span></>}
                  {claimedByOther && <><Lock size={14}/><span>Locked by <b>{claim?.team_name}</b></span></>}
                  {!claim?.claimed_by_team_id && !isFull && <><Unlock size={14}/><span>Available ({2 - claimCount}/2 slots)</span></>}
                  {isFull && !claimedByOther && !isClaimedByUser && <><AlertCircle size={14}/><span>Full (2/2 teams)</span></>}
                </div>

                {canLock && !userClaim && !claimedByOther && !isFull && (
                  <button
                    className="lock-btn"
                    onClick={() => handleLock(problem.id)}
                    disabled={busyProblemId === problem.id}
                  >
                    {busyProblemId === problem.id ? "Locking…" : "Lock Problem"}
                  </button>
                )}

                {userClaim && userClaim.problem_id !== problem.id && (
                  <span className="already-locked">Already locked another problem</span>
                )}
              </footer>
            </article>
          );
        })}
      </div>

      {problems.length === 0 && (
        <section className="empty"><FileText/><h2>No problem statements</h2><p>Problem statements will appear once the event is configured.</p></section>
      )}
    </Shell>
  );
}

// ============ Submissions (Phase 1 & 2) ============
function Submissions() {
  const [event, setEvent] = useState<EventControl | null>(null);
  const [team, setTeam] = useState<Team | null>(null);
  const [session, setSession] = useState<{team_id: string; problem_id: string; timer_started_at: string} | null>(null);
  const [submissions, setSubmissions] = useState<Array<{
    id: string; file_name: string; submission_phase: "phase1" | "phase2"; created_at: string; size_bytes: number;
  }>>([]);
  const [phase2Links, setPhase2Links] = useState<{repository_url: string | null; demo_url: string | null} | null>(null);
  const [userRole, setUserRole] = useState<Role | null>(null);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  useEffect(() => {
    const sb = supabase!;
    let alive = true;

    async function load() {
      const {data: ec} = await sb.from("hackorbital_event_control").select("*").eq("id", 1).single();
      if (alive && ec) setEvent(ec as EventControl);

      const {data: {user}} = await sb.auth.getUser();
      if (!user) return;

      const {data: profile} = await sb.from("profiles").select("team_id").eq("id", user.id).maybeSingle();
      if (!profile?.team_id) return;

      const {data: teamData} = await sb.from("teams").select("*").eq("id", profile.team_id).maybeSingle();
      if (alive && teamData) setTeam(teamData as Team);

      const {data: sess} = await sb.from("team_submission_sessions").select("*").eq("team_id", profile.team_id).maybeSingle();
      if (alive && sess) setSession(sess as any);

      const {data: subs} = await sb.from("team_submissions").select("id,file_name,submission_phase,created_at,size_bytes").eq("team_id", profile.team_id).order("created_at", {ascending: false});
      if (alive && subs) setSubmissions(subs as any);

      const {data: p2} = await sb.from("team_phase2_submission_details").select("repository_url,demo_url").eq("team_id", profile.team_id).maybeSingle();
      if (alive && p2) setPhase2Links(p2 as any);

      const {data: roles} = await sb.from("user_roles").select("role").eq("user_id", user.id);
      if (alive && roles?.[0]) setUserRole(roles[0].role as Role);
    }
    load();

    const channel = sb.channel("submissions").on("postgres_changes", {event: "*", schema: "public", table: "team_submissions"}, () => load()).subscribe();
    const eventChannel = sb.channel("event-sub").on("postgres_changes", {event: "*", schema: "public", table: "hackorbital_event_control"}, payload => setEvent(payload.new as EventControl)).subscribe();

    return () => { alive = false; sb.removeChannel(channel); sb.removeChannel(eventChannel); };
  }, [supabase]);

  const canSubmitPhase1 = event?.is_live && (event?.current_phase === "lock_open" || event?.current_phase === "phase1") && session && userRole === "team_leader";
  const canSubmitPhase2 = event?.is_live && event?.current_phase === "phase2" && team?.is_qualified_phase2 && userRole === "team_leader";
  const canEditPhase2Links = canSubmitPhase2;

  const timerEnd = session ? new Date(session.timer_started_at).getTime() + 4 * 60 * 60 * 1000 : 0;
  const phase1TimeLeft = timerEnd > Date.now() ? timerEnd - Date.now() : 0;
  const phase2Deadline = event?.phase2_deadline_at ? new Date(event.phase2_deadline_at).getTime() : 0;
  const phase2TimeLeft = phase2Deadline > Date.now() ? phase2Deadline - Date.now() : 0;

  async function handleUpload(file: File, phase: "phase1" | "phase2") {
    if (!team || !session || !supabase) return;
    setUploading(true);
    setError("");
    setSuccess("");

    // 1. Upload to Storage
    const ext = file.name.split(".").pop() || "";
    const uniqueName = `${Date.now()}-${Math.random().toString(36).slice(2)}.${ext}`;
    const storagePath = `${team.id}/${session.problem_id}/${phase}/${uniqueName}`;

    const {error: uploadError} = await supabase.storage.from("hackorbital-submissions").upload(storagePath, file);
    if (uploadError) { setUploading(false); setError(uploadError.message); return; }

    // 2. Register submission via RPC
    const {error: rpcError} = await supabase.rpc("register_team_submission", {
      p_team_id: team.id,
      p_problem_id: session.problem_id,
      p_submission_phase: phase,
      p_file_name: file.name,
      p_storage_path: storagePath,
      p_mime_type: file.type,
      p_size_bytes: file.size
    });
    if (rpcError) {
      // Clean up storage object
      await supabase.storage.from("hackorbital-submissions").remove([storagePath]);
      setUploading(false);
      setError(rpcError.message);
      return;
    }

    setUploading(false);
    setSuccess(`${phase.toUpperCase()} submission uploaded!`);
    // Refresh will happen via realtime
  }

  async function handlePhase2LinksSave(repoUrl: string, demoUrl: string) {
    if (!team || !session || !supabase) return;
    setError(""); setSuccess("");
    const {error} = await supabase.from("team_phase2_submission_details").upsert({
      team_id: team.id,
      problem_id: session.problem_id,
      repository_url: repoUrl || null,
      demo_url: demoUrl || null,
      submitted_by: (await supabase.auth.getUser()).data.user?.id
    });
    if (error) setError(error.message);
    else { setSuccess("Phase 2 links saved!"); setPhase2Links({repository_url: repoUrl, demo_url: demoUrl}); }
  }

  function formatTime(ms: number) {
    const h = Math.floor(ms / 3600000);
    const m = Math.floor((ms % 3600000) / 60000);
    const s = Math.floor((ms % 60000) / 1000);
    return `${h}h ${m}m ${s}s`;
  }

  return (
    <Shell title="Submissions" description="Phase 1 and Phase 2 files, status and deadlines." active="Submissions">
      {!event?.is_live && <div className="alert"><b>EVENT NOT STARTED</b><span>Submissions open when the organizer launches the event.</span></div>}

      {event?.is_live && !session && <div className="alert"><b>NO PROBLEM LOCKED</b><span>Your team leader must lock a problem in the Problem Pool first.</span></div>}

      {session && event?.current_phase === "lock_open" && (
        <div className="alert" style={{borderColor: "#63e6df44", background: "#63e6df16"}}>
          <b>LOCK WINDOW ACTIVE</b><span>Your team has locked a problem. Phase 1 timer will start when the organizer advances to Phase 1.</span>
        </div>
      )}

      {session && (event?.current_phase === "phase1" || event?.current_phase === "lock_open") && phase1TimeLeft > 0 && (
        <div className="alert" style={{borderColor: phase1TimeLeft < 600000 ? "#ff6c7944" : "#63e6df44", background: phase1TimeLeft < 600000 ? "#ff6c7916" : "#63e6df16"}}>
          <b>PHASE 1 TIMER</b><span>Time remaining: <b>{formatTime(phase1TimeLeft)}</b> — Upload your Phase 1 deliverable before the timer expires.</span>
        </div>
      )}

      {session && (event?.current_phase === "phase1" || event?.current_phase === "lock_open") && phase1TimeLeft <= 0 && (
        <div className="alert" style={{borderColor: "#ff6c7944", background: "#ff6c7916"}}><b>PHASE 1 TIMER EXPIRED</b><span>Phase 1 submission window has closed.</span></div>
      )}

      {event?.current_phase === "phase2" && team?.is_qualified_phase2 && phase2TimeLeft > 0 && (
        <div className="alert" style={{borderColor: phase2TimeLeft < 3600000 ? "#ff6c7944" : "#63e6df44", background: phase2TimeLeft < 3600000 ? "#ff6c7916" : "#63e6df16"}}>
          <b>PHASE 2 ACTIVE</b><span>Deadline: <b>{new Date(event.phase2_deadline_at!).toLocaleString()}</b> — Upload final deliverable and add repo/demo links.</span>
        </div>
      )}

      {event?.current_phase === "phase2" && (!team?.is_qualified_phase2 || phase2TimeLeft <= 0) && (
        <div className="alert"><b>PHASE 2 NOT AVAILABLE</b><span>{!team?.is_qualified_phase2 ? "Team not qualified for Phase 2." : "Phase 2 deadline has passed."}</span></div>
      )}

      {error && <div className="error">{error}</div>}
      {success && <div className="notice">{success}</div>}

      {session && (
        <div className="submissions-grid">
          {/* Phase 1 Upload */}
          <section className="submission-section">
            <h3><FileText size={18}/> Phase 1 Deliverable</h3>
            <p className="sub-desc">Upload your Phase 1 submission (code, docs, artifacts). Max 100 MB.</p>
            {submissions.filter(s => s.submission_phase === "phase1").map(s => (
              <div key={s.id} className="submission-row">
                <span>{s.file_name}</span>
                <small>{new Date(s.created_at).toLocaleString()} · {(s.size_bytes / 1024 / 1024).toFixed(1)} MB</small>
              </div>
            ))}
            {submissions.filter(s => s.submission_phase === "phase1").length === 0 && <p className="no-subs">No Phase 1 submission yet.</p>}
            {canSubmitPhase1 && phase1TimeLeft > 0 && (
              <UploadDropzone onUpload={f => handleUpload(f, "phase1")} uploading={uploading}/>
            )}
          </section>

          {/* Phase 2 Upload */}
          <section className="submission-section">
            <h3><Rocket size={18}/> Phase 2 Deliverable</h3>
            <p className="sub-desc">Upload your final Phase 2 submission. Available after qualification.</p>
            {submissions.filter(s => s.submission_phase === "phase2").map(s => (
              <div key={s.id} className="submission-row">
                <span>{s.file_name}</span>
                <small>{new Date(s.created_at).toLocaleString()} · {(s.size_bytes / 1024 / 1024).toFixed(1)} MB</small>
              </div>
            ))}
            {submissions.filter(s => s.submission_phase === "phase2").length === 0 && <p className="no-subs">No Phase 2 submission yet.</p>}
            {canSubmitPhase2 && phase2TimeLeft > 0 && (
              <UploadDropzone onUpload={f => handleUpload(f, "phase2")} uploading={uploading}/>
            )}
          </section>

          {/* Phase 2 Links */}
          {team?.is_qualified_phase2 && (
            <section className="submission-section">
              <h3><ExternalLink size={18}/> Phase 2 Links</h3>
              <p className="sub-desc">Repository and demo URLs for judge review.</p>
              <div className="links-form">
                <div>
                  <label>Repository URL (HTTPS)</label>
                  <input type="url" placeholder="https://github.com/..." defaultValue={phase2Links?.repository_url ?? ""} onBlur={e => handlePhase2LinksSave(e.target.value, phase2Links?.demo_url ?? "")} disabled={!canEditPhase2Links}/>
                </div>
                <div>
                  <label>Demo URL (HTTPS)</label>
                  <input type="url" placeholder="https://your-demo.vercel.app" defaultValue={phase2Links?.demo_url ?? ""} onBlur={e => handlePhase2LinksSave(phase2Links?.repository_url ?? "", e.target.value)} disabled={!canEditPhase2Links}/>
                </div>
              </div>
            </section>
          )}
        </div>
      )}

      {!session && event?.is_live && (
        <section className="empty"><FileText/><h2>No active problem</h2><p>Your team leader needs to lock a problem in the Problem Pool.</p></section>
      )}
    </Shell>
  );
}

// ============ Upload Dropzone Component ============
function UploadDropzone({onUpload, uploading}: {onUpload: (file: File) => void; uploading: boolean}) {
  const [dragActive, setDragActive] = useState(false);
  const inputRef = useRef<HTMLInputElement | null>(null);

  function handleDrop(e: React.DragEvent) {
    e.preventDefault();
    setDragActive(false);
    if (e.dataTransfer.files[0]) onUpload(e.dataTransfer.files[0]);
  }
  function handleSelect(e: React.ChangeEvent<HTMLInputElement>) {
    if (e.target.files?.[0]) onUpload(e.target.files[0]);
  }

  return (
    <div className={`dropzone ${dragActive ? "active" : ""}`} onDragOver={e => {e.preventDefault(); setDragActive(true);}} onDragLeave={e => {e.preventDefault(); setDragActive(false);}} onDrop={handleDrop}>
      <input type="file" ref={inputRef} onChange={handleSelect} style={{display: "none"}} id="file-upload"/>
      <label htmlFor="file-upload" className="dropzone-label">
        {uploading ? "Uploading…" : dragActive ? "Drop file here" : "Click or drag file to upload"}
      </label>
    </div>
  );
}

// ============ Scoreboards ============
function Scoreboards() {
  const [event, setEvent] = useState<EventControl | null>(null);
  const [phase1Scores, setPhase1Scores] = useState<Array<any>>([]);
  const [phase2Scores, setPhase2Scores] = useState<Array<any>>([]);
  const [teams, setTeams] = useState<Team[]>([]);

  useEffect(() => {
    const sb = supabase!;
    let alive = true;

    async function load() {
      const {data: ec} = await sb.from("hackorbital_event_control").select("*").eq("id", 1).single();
      if (alive && ec) setEvent(ec as EventControl);

      const {data: t} = await sb.from("teams").select("*").order("name");
      if (alive && t) setTeams(t as Team[]);

      const {data: p1} = await sb.from("phase1_evaluations").select("*").order("created_at", {ascending: false});
      if (alive && p1) setPhase1Scores(p1);

      const {data: p2} = await sb.from("evaluations").select("*").order("created_at", {ascending: false});
      if (alive && p2) setPhase2Scores(p2);
    }
    load();

    const c1 = sb.channel("p1").on("postgres_changes", {event: "*", schema: "public", table: "phase1_evaluations"}, () => load()).subscribe();
    const c2 = sb.channel("p2").on("postgres_changes", {event: "*", schema: "public", table: "evaluations"}, () => load()).subscribe();
    const ec = sb.channel("ec-sb").on("postgres_changes", {event: "*", schema: "public", table: "hackorbital_event_control"}, payload => setEvent(payload.new as EventControl)).subscribe();

    return () => { sb.removeChannel(c1); sb.removeChannel(c2); sb.removeChannel(ec); };
  }, [supabase]);

  // Compute aggregated scores per team
  function getTeamPhase1(teamId: string) {
    const scores = phase1Scores.filter(s => s.team_id === teamId);
    if (!scores.length) return null;
    const avg = (arr: number[]) => arr.reduce((a, b) => a + b, 0) / arr.length;
    return {
      innovation: avg(scores.map(s => s.innovation)),
      technical: avg(scores.map(s => s.technical)),
      feasibility: avg(scores.map(s => s.feasibility)),
      relevance: avg(scores.map(s => s.relevance)),
      presentation: avg(scores.map(s => s.presentation)),
      uiux: avg(scores.map(s => s.uiux)),
      total: avg(scores.map(s => s.total)),
      qualifies: scores.some(s => s.recommend_phase2),
      judges: scores.length
    };
  }

  function getTeamPhase2(teamId: string) {
    const scores = phase2Scores.filter(s => s.team_id === teamId);
    if (!scores.length) return null;
    const avg = (arr: number[]) => arr.reduce((a, b) => a + b, 0) / arr.length;
    return {
      innovation: avg(scores.map(s => s.innovation)),
      technical: avg(scores.map(s => s.technical)),
      feasibility: avg(scores.map(s => s.feasibility)),
      relevance: avg(scores.map(s => s.relevance)),
      presentation: avg(scores.map(s => s.presentation)),
      uiux: avg(scores.map(s => s.uiux)),
      total: avg(scores.map(s => s.total)),
      judges: scores.length
    };
  }

  const phase1Rows = teams.map(t => ({team: t, scores: getTeamPhase1(t.id)})).sort((a, b) => (b.scores?.total ?? -1) - (a.scores?.total ?? -1));
  const phase2Rows = teams.map(t => ({team: t, scores: getTeamPhase2(t.id)})).filter(r => r.scores).sort((a, b) => (b.scores!.total) - (a.scores!.total));

  return (
    <Shell title="Scoreboards" description="Independent judge evaluations for both phases." active="Scoreboards">
      {!event?.is_live && <div className="alert"><b>EVENT NOT STARTED</b><span>Scores appear after the event launches.</span></div>}

      <div className="scoreboard-tabs">
        <button className="tab active">Phase 1</button>
        <button className="tab">Phase 2</button>
      </div>

      {/* Phase 1 Table */}
      <section className="scoreboard-section">
        <h3>Phase 1 Evaluations</h3>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Rank</th><th>Team</th><th>Innovation (25)</th><th>Technical (20)</th><th>Feasibility (15)</th>
                <th>Relevance (15)</th><th>Presentation (15)</th><th>UI/UX (10)</th><th>Total (100)</th>
                <th>Phase 2?</th><th>Judges</th>
              </tr>
            </thead>
            <tbody>
              {phase1Rows.map((row, i) => (
                <tr key={row.team.id}>
                  <td><b>#{i + 1}</b></td>
                  <td>{row.team.name} {row.team.is_qualified_phase2 && <span className="qualified-badge">QUALIFIED</span>}</td>
                  <td>{row.scores?.innovation.toFixed(1) ?? "—"}</td>
                  <td>{row.scores?.technical.toFixed(1) ?? "—"}</td>
                  <td>{row.scores?.feasibility.toFixed(1) ?? "—"}</td>
                  <td>{row.scores?.relevance.toFixed(1) ?? "—"}</td>
                  <td>{row.scores?.presentation.toFixed(1) ?? "—"}</td>
                  <td>{row.scores?.uiux.toFixed(1) ?? "—"}</td>
                  <td><b>{row.scores?.total.toFixed(1) ?? "—"}</b></td>
                  <td>{row.scores?.qualifies ? "✓ Yes" : "✗ No"}</td>
                  <td>{row.scores?.judges ?? 0}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {phase1Rows.every(r => !r.scores) && <p className="no-data">No Phase 1 evaluations yet.</p>}
      </section>

      {/* Phase 2 Table */}
      <section className="scoreboard-section">
        <h3>Phase 2 Evaluations</h3>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Rank</th><th>Team</th><th>Innovation (25)</th><th>Technical (20)</th><th>Feasibility (15)</th>
                <th>Relevance (15)</th><th>Presentation (15)</th><th>UI/UX (10)</th><th>Total (100)</th>
                <th>Judges</th>
              </tr>
            </thead>
            <tbody>
              {phase2Rows.map((row, i) => (
                <tr key={row.team.id}>
                  <td><b>#{i + 1}</b></td>
                  <td>{row.team.name}</td>
                  <td>{row.scores!.innovation.toFixed(1)}</td>
                  <td>{row.scores!.technical.toFixed(1)}</td>
                  <td>{row.scores!.feasibility.toFixed(1)}</td>
                  <td>{row.scores!.relevance.toFixed(1)}</td>
                  <td>{row.scores!.presentation.toFixed(1)}</td>
                  <td>{row.scores!.uiux.toFixed(1)}</td>
                  <td><b>{row.scores!.total.toFixed(1)}</b></td>
                  <td>{row.scores!.judges}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {phase2Rows.length === 0 && <p className="no-data">No Phase 2 evaluations yet.</p>}
      </section>
    </Shell>
  );
}

// ============ Organizer Console ============
function OrganizerConsole() {
  const [event, setEvent] = useState<EventControl | null>(null);
  const [teams, setTeams] = useState<Team[]>([]);
  const [allowedUsers, setAllowedUsers] = useState<Array<{email: string; assigned_role: Role; team_name: string | null}>>([]);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  useEffect(() => {
    const sb = supabase!;
    let alive = true;

    async function load() {
      const {data: ec} = await sb.from("hackorbital_event_control").select("*").eq("id", 1).single();
      if (alive && ec) setEvent(ec as EventControl);

      const {data: t} = await sb.from("teams").select("*").order("name");
      if (alive && t) setTeams(t as Team[]);

      const {data: au} = await sb.from("allowed_users").select("*").order("email");
      if (alive && au) setAllowedUsers(au as any);
    }
    load();

    const ec = sb.channel("ec-admin").on("postgres_changes", {event: "*", schema: "public", table: "hackorbital_event_control"}, payload => setEvent(payload.new as EventControl)).subscribe();
    const tc = sb.channel("teams-admin").on("postgres_changes", {event: "*", schema: "public", table: "teams"}, () => load()).subscribe();
    const auc = sb.channel("au-admin").on("postgres_changes", {event: "*", schema: "public", table: "allowed_users"}, () => load()).subscribe();

    return () => { sb.removeChannel(ec); sb.removeChannel(tc); sb.removeChannel(auc); };
  }, [supabase]);

  async function callRpc(name: string, params: any = {}) {
    const sb = supabase;
    if (!sb) return;
    setBusy(name); setError(""); setSuccess("");
    const {error} = await sb.rpc(name, params);
    setBusy(null);
    if (error) setError(error.message);
    else setSuccess(`${name} executed successfully`);
  }

  return (
    <Shell title="Organizer console" description="Event controls, teams, participants, qualification and reset." active="Organizer console">
      {error && <div className="error">{error}</div>}
      {success && <div className="notice">{success}</div>}

      {/* Event Control */}
      <section className="admin-section">
        <h3><Gauge size={18}/> Event Control</h3>
        <div className="admin-grid">
          <div className="admin-card">
            <h4>Current State</h4>
            <p><b>Live:</b> {event?.is_live ? "YES" : "NO"}</p>
            <p><b>Phase:</b> {event?.current_phase ?? "—"}</p>
            <p><b>Started:</b> {event?.event_started_at ? new Date(event.event_started_at).toLocaleString() : "—"}</p>
            <p><b>Lock Deadline:</b> {event?.problem_lock_deadline_at ? new Date(event.problem_lock_deadline_at).toLocaleString() : "—"}</p>
            <p><b>Phase 2 Deadline:</b> {event?.phase2_deadline_at ? new Date(event.phase2_deadline_at).toLocaleString() : "—"}</p>
          </div>
          <div className="admin-card">
            <h4>Actions</h4>
            <div className="btn-group">
              <button className={event?.is_live ? "secondary" : "primary"} onClick={() => callRpc("set_hackorbital_event_live", {p_is_live: !event?.is_live})} disabled={!!busy}>
                {event?.is_live ? "Stop Event" : "Launch Event"}
              </button>
              {event?.is_live && event?.current_phase === "lock_open" && (
                <button className="primary" onClick={() => callRpc("set_hackorbital_event_phase", {p_phase: "phase1"})} disabled={!!busy}>Advance to Phase 1</button>
              )}
              {event?.is_live && event?.current_phase === "phase1" && (
                <button className="primary" onClick={() => callRpc("set_hackorbital_event_phase", {p_phase: "phase1_review"})} disabled={!!busy}>Advance to Review</button>
              )}
              {event?.is_live && event?.current_phase === "phase1_review" && (
                <button className="primary" onClick={() => callRpc("set_hackorbital_event_phase", {p_phase: "phase2"})} disabled={!!busy}>Advance to Phase 2</button>
              )}
              {event?.is_live && event?.current_phase === "lock_open" && (
                <button className="secondary" onClick={() => callRpc("auto_assign_unlocked_teams_after_deadline")} disabled={!!busy}>Force Auto-Assign Now</button>
              )}
              <button className="danger" onClick={() => {if (confirm("Full reset? This deletes ALL submissions, evaluations, locks, and timers. Teams and whitelist are preserved.")) callRpc("reset_hackorbital_event");}} disabled={!!busy}>Full Reset</button>
            </div>
          </div>
        </div>
      </section>

      {/* Team Management */}
      <section className="admin-section">
        <h3><Users size={18}/> Teams & Qualification</h3>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Team</th><th>Leader</th><th>Qualified for Phase 2</th><th>Action</th></tr></thead>
            <tbody>
              {teams.map(t => (
                <tr key={t.id}>
                  <td>{t.name}</td>
                  <td>{t.leader_user_id ? "Assigned" : "—"}</td>
                  <td>{t.is_qualified_phase2 ? "✓ Yes" : "✗ No"}</td>
                  <td>
                    <button className={t.is_qualified_phase2 ? "secondary" : "primary"} onClick={() => callRpc("set_team_qualification", {p_team_id: t.id, p_qualified: !t.is_qualified_phase2})} disabled={!!busy}>
                      {t.is_qualified_phase2 ? "Disqualify" : "Qualify"}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Whitelist Management */}
      <section className="admin-section">
        <h3><Shield size={18}/> Whitelist (Allowed Users)</h3>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Email</th><th>Role</th><th>Team</th><th>Action</th></tr></thead>
            <tbody>
              {allowedUsers.map(u => (
                <tr key={u.email}>
                  <td>{u.email}</td>
                  <td>{roleLabel[u.assigned_role]}</td>
                  <td>{u.team_name ?? "—"}</td>
                  <td>
                    <button className="secondary" onClick={() => callRpc("sync_whitelisted_user", {p_user_id: u.email})} disabled={!!busy}>Sync</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="admin-hint">Add users in Supabase Dashboard → Authentication → Users, then add to <code>allowed_users</code> table with role and team.</p>
      </section>
    </Shell>
  );
}

// ============ App ============
export default function App() {
  return (
    <Routes>
      <Route path="/" element={<Login/>}/>
      <Route path="/workspace" element={<Guard><Workspace/></Guard>}/>
      <Route path="/problems" element={<Guard roles={["team_leader", "participant"]}><ProblemPool/></Guard>}/>
      <Route path="/submissions" element={<Guard roles={["team_leader", "participant"]}><Submissions/></Guard>}/>
      <Route path="/scores" element={<Guard roles={["admin", "judge"]}><Scoreboards/></Guard>}/>
      <Route path="/admin" element={<Guard roles={["admin"]}><OrganizerConsole/></Guard>}/>
      <Route path="*" element={<Navigate to="/" replace/>}/>
    </Routes>
  );
}