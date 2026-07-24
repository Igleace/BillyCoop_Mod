using BillyCoop.Hooks.Asm;
using BillyCoop.Memory;
using Reloaded.Mod.Interfaces;
using System;
using System.Runtime.InteropServices;

namespace BillyCoop.Hooks.View
{
    internal sealed class OrangeBossViewHook
    {
        private readonly ILogger _logger;
        private readonly IModConfig _modConfig;
        private readonly CoopGlobals _globals;

        private IntPtr _codeCave = IntPtr.Zero;

        private const int PadFlags = 0x00645538;

        private const int AddrConfigureViewportForSlot = 0x004117C0;
        private const int AddrSetActiveCamera = 0x0040AD70;
        private const int AddrUpdateLights = 0x00456E00;
        private const int AddrExecuteViewportRenderPass = 0x00456D10;
        private const int AddrSetFlag = 0x00411C90;
        private const int AddrRenderPrep = 0x00456D00;

        private const int AddrHook = 0x0045CEED;
        private const int AddrReturn = 0x0045CF16;
        private const int HookLength = 6;

        private const uint MEM_COMMIT = 0x1000;
        private const uint MEM_RESERVE = 0x2000;
        private const uint PAGE_EXECUTE_READWRITE = 0x40;

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr VirtualAlloc(
            IntPtr lpAddress,
            UIntPtr dwSize,
            uint flAllocationType,
            uint flProtect);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool VirtualProtect(
            IntPtr lpAddress,
            UIntPtr dwSize,
            uint flNewProtect,
            out uint lpflOldProtect);

        public OrangeBossViewHook(ILogger logger, IModConfig modConfig, CoopGlobals globals)
        {
            _logger = logger;
            _modConfig = modConfig;
            _globals = globals;
        }

        public void Install()
        {
            _codeCave = VirtualAlloc(
                IntPtr.Zero,
                (UIntPtr)0x1000,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE);

            if (_codeCave == IntPtr.Zero)
                throw new Exception("VirtualAlloc OrangeBossViewHook failed.");

            int caveAddr = _codeCave.ToInt32();
            var caveBytes = BuildCodeCave(caveAddr);

            Marshal.Copy(caveBytes, 0, _codeCave, caveBytes.Length);
            InstallEntryPatch(caveAddr);

            _logger.WriteLine($"[{_modConfig.ModId}] OrangeBossViewHook @ 0x{caveAddr:X8}");
        }

        private void InstallEntryPatch(int caveAddr)
        {
            if (!VirtualProtect((IntPtr)AddrHook, (UIntPtr)HookLength, PAGE_EXECUTE_READWRITE, out uint oldProtect))
                throw new Exception("VirtualProtect failed on OrangeBossViewHook.");

            var patch = new byte[HookLength];
            int rel = caveAddr - (AddrHook + 5);

            patch[0] = 0xE9;
            patch[1] = (byte)(rel & 0xFF);
            patch[2] = (byte)((rel >> 8) & 0xFF);
            patch[3] = (byte)((rel >> 16) & 0xFF);
            patch[4] = (byte)((rel >> 24) & 0xFF);
            patch[5] = 0x90;

            Marshal.Copy(patch, 0, (IntPtr)AddrHook, HookLength);
            VirtualProtect((IntPtr)AddrHook, (UIntPtr)HookLength, oldProtect, out _);
        }

        private byte[] BuildCodeCave(int caveAddr)
        {
            var w = new X86Writer(caveAddr);

            w.PopEdi();
            int jeSkipRender = w.JeNearPlaceholder();

            EmitBossRenderSlot(w, 0, 0x05, 0x00);
            EmitBossRenderSlot(w, 1, 0x06, 0x01);
            EmitBossRenderSlot(w, 2, 0x07, 0x02);
            EmitBossRenderSlot(w, 3, 0x08, 0x03);

            w.PushImm8(0x00);
            int callCfg0a = w.CallRel32Placeholder();
            w.AddEspImm8(0x04);

            w.PushImm8(0x00);
            int callCfg0b = w.CallRel32Placeholder();

            w.PushImm8(0x3C);
            int call3C = w.CallRel32Placeholder();

            w.PushImm8(0x3E);
            int call3E = w.CallRel32Placeholder();

            w.PushImm8(0x3F);
            int call3F = w.CallRel32Placeholder();

            w.AddEspImm8(0x10);

            int skipRender = w.Position;
            int jmpReturn = w.JmpRel32Placeholder();

            w.PatchJccRel32(jeSkipRender, skipRender);

            w.PatchCallRel32(callCfg0a, AddrConfigureViewportForSlot);
            w.PatchCallRel32(callCfg0b, AddrConfigureViewportForSlot);
            w.PatchCallRel32(call3C, AddrSetFlag);
            w.PatchCallRel32(call3E, AddrSetFlag);
            w.PatchCallRel32(call3F, AddrSetFlag);
            w.PatchJmpRel32(jmpReturn, AddrReturn);

            return w.ToArray();
        }

        private void EmitBossRenderSlot(X86Writer w, int padOffset, byte viewportId, byte cameraIndex)
        {
            w.CmpBytePtrAbsImm8(PadFlags + padOffset, 0x00);
            int jeSkip = w.JeNearPlaceholder();

            w.PushImm8(viewportId);
            int callCfgViewport = w.CallRel32Placeholder();

            w.PushImm8(cameraIndex);
            int callSetCam = w.CallRel32Placeholder();

            w.AddEspImm8(0x08);

            int callRenderPrep = w.CallRel32Placeholder();

            w.MovEcxEsi();
            int callUpdateLights = w.CallRel32Placeholder();

            w.MovEaxPtrEsiDisp(0x30);
            w.NotEax();
            w.AndEaxImm8(0x01);
            w.PushEax();
            w.MovEcxEsi();
            int callRenderPass = w.CallRel32Placeholder();

            int after = w.Position;

            w.PatchJccRel32(jeSkip, after);
            w.PatchCallRel32(callCfgViewport, AddrConfigureViewportForSlot);
            w.PatchCallRel32(callSetCam, AddrSetActiveCamera);
            w.PatchCallRel32(callRenderPrep, AddrRenderPrep);
            w.PatchCallRel32(callUpdateLights, AddrUpdateLights);
            w.PatchCallRel32(callRenderPass, AddrExecuteViewportRenderPass);
        }
    }
}