using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Threading;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace BrowserGuardFirewall
{
    public sealed class GuardService : ServiceBase
    {
        private GuardEngine engine;
        private RequestHandler handler;
        private WindowsSessionGuard sessions;
        private Timer timer;
        private volatile bool stopping;
        private readonly List<NamedPipeServerStream> pipes = new List<NamedPipeServerStream>();
        private readonly List<Thread> workers = new List<Thread>();

        public GuardService()
        {
            ServiceName = Gateway.ServiceName;
            CanStop = true;
            CanShutdown = true;
            CanHandlePowerEvent = true;
            CanHandleSessionChangeEvent = true;
            AutoLog = false;
        }

        protected override void OnStart(string[] args)
        {
            string directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "BrowserGuardFirewall");
            sessions = new WindowsSessionGuard();
            engine = new GuardEngine(Path.Combine(directory, "config.json"), new WindowsFirewallBackend(), sessions);
            engine.Initialize();
            handler = new RequestHandler(engine);
            stopping = false;
            timer = new Timer(delegate { try { engine.Tick(); } catch { } }, null, 1000, 1000);
            for (int i = 0; i < 4; i++)
            {
                Thread thread = new Thread(PipeLoop) { IsBackground = true, Name = "BrowserGuard pipe" };
                workers.Add(thread);
                thread.Start();
            }
        }

        private static PipeSecurity Security()
        {
            PipeSecurity security = new PipeSecurity();
            security.SetAccessRuleProtection(true, false);
            security.SetOwner(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null));
            security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
            security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
            // Read/Write includes Synchronize but does not grant CreateNewInstance.
            security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null), PipeAccessRights.ReadWrite, AccessControlType.Allow));
            return security;
        }

        private void PipeLoop()
        {
            while (!stopping)
            {
                NamedPipeServerStream pipe = null;
                try
                {
                    pipe = new NamedPipeServerStream(Gateway.PipeName, PipeDirection.InOut, 4,
                        PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 4096, 4096, Security());
                    lock (pipes) { pipes.Add(pipe); }
                    pipe.WaitForConnection();
                    long requestEpoch = sessions.Epoch;
                    Request request = WireProtocol.ReadBounded<Request>(pipe, 5000);
                    bool administrator = false;
                    bool authenticated = false;
                    pipe.RunAsClient(delegate
                    {
                        using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
                        {
                            authenticated = identity.IsAuthenticated && !identity.IsAnonymous;
                            administrator = new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
                        }
                    });
                    if (!authenticated || stopping) continue;
                    int clientSessionId = GetClientSessionId(pipe);
                    if (stopping) continue;
                    Reply reply = handler.Handle(request, administrator, clientSessionId, requestEpoch);
                    WireProtocol.WriteBounded(pipe, reply, 3000);
                }
                catch { if (!stopping) Thread.Sleep(150); }
                finally
                {
                    if (pipe != null) { lock (pipes) { pipes.Remove(pipe); } pipe.Dispose(); }
                }
            }
        }

        private void StopGuard()
        {
            stopping = true;
            if (sessions != null) sessions.SetRequestsSuspended(true);
            if (timer != null) { timer.Dispose(); timer = null; }
            try { if (engine != null) engine.Lock(); } catch { }
            lock (pipes) { foreach (NamedPipeServerStream pipe in pipes) { try { pipe.Dispose(); } catch { } } }
            foreach (Thread thread in workers) { thread.Join(1500); }
            workers.Clear();
        }
        protected override void OnStop() { StopGuard(); }
        protected override void OnShutdown() { StopGuard(); base.OnShutdown(); }
        protected override bool OnPowerEvent(PowerBroadcastStatus status)
        {
            if (status == PowerBroadcastStatus.Suspend || status == PowerBroadcastStatus.ResumeAutomatic || status == PowerBroadcastStatus.ResumeSuspend || status == PowerBroadcastStatus.ResumeCritical)
            {
                if (sessions != null) sessions.SetRequestsSuspended(status == PowerBroadcastStatus.Suspend);
                try { if (engine != null) engine.Lock(); } catch { }
            }
            return true;
        }

        protected override void OnSessionChange(SessionChangeDescription changeDescription)
        {
            // Marking is independent of the engine monitor, so a session lock can
            // invalidate an in-progress PIN authentication without waiting for it.
            if (sessions != null) sessions.NotifySessionChange((SessionNotification)(int)changeDescription.Reason, changeDescription.SessionId);
            try { if (engine != null) engine.Lock(); } catch { }
            base.OnSessionChange(changeDescription);
        }

        private static int GetClientSessionId(NamedPipeServerStream pipe)
        {
            uint processId, sessionId;
            if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out processId) || !GetNamedPipeClientSessionId(pipe.SafePipeHandle, out sessionId) || processId == 0 || processId > Int32.MaxValue || sessionId == 0 || sessionId > Int32.MaxValue) throw new UnauthorizedAccessException("Die Windows-Sitzung des Clients konnte nicht geprüft werden.");
            using (Process client = Process.GetProcessById((int)processId))
            {
                if (client.SessionId != (int)sessionId) throw new UnauthorizedAccessException("Die Windows-Sitzung des Clients stimmt nicht überein.");
            }
            return (int)sessionId;
        }
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint processId);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetNamedPipeClientSessionId(SafePipeHandle pipe, out uint sessionId);
    }
    public static class ServiceProgram
    {
        public static void Main() { ServiceBase.Run(new GuardService()); }
    }
}
