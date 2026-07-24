using BillyCoop.Hooks.Asm;
using BillyCoop.Memory;
using Reloaded.Mod.Interfaces;
using System;
using System.Runtime.InteropServices;

namespace BillyCoop.Hooks.View
{
    internal sealed class BaseViewHook
    {
        private readonly ILogger _logger;
        private readonly IModConfig _modConfig;
        private readonly CoopGlobals _globals;

        private IntPtr _codeCave = IntPtr.Zero;

        private const int PadFlags = 0x00645538;

        private const int AddrSetViewPlayer = 0x0040AD70;
        private const int AddrSetViewId = 0x004117C0;
        private const int AddrHudCtxCall = 0x00411310;
        private const int AddrCalcFloat = 0x0048DE70;
        private const int AddrApplyViewA = 0x00457C60;
        private const int AddrApplyViewB = 0x00457B80;
        private const int AddrFinalizeView = 0x00456D10;

        private const int AddrSetFlag = 0x00411C90;
        private const int AddrReturn = 0x00457608;

        private const int HudContext = 0x006459F8;

        private const int AddrHook = 0x004575CF;
        private const int HookLength = 5;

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

        public BaseViewHook(ILogger logger, IModConfig modConfig, CoopGlobals globals)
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
                throw new Exception("VirtualAlloc BaseViewHook failed.");

            int caveAddr = _codeCave.ToInt32();
            var caveBytes = BuildCodeCave(caveAddr);

            Marshal.Copy(caveBytes, 0, _codeCave, caveBytes.Length);
            InstallEntryPatch(caveAddr);

            _logger.WriteLine($"[{_modConfig.ModId}] BaseViewHook @ 0x{caveAddr:X8}");
        }

        private void InstallEntryPatch(int caveAddr)
        {
            if (!VirtualProtect((IntPtr)AddrHook, (UIntPtr)HookLength, PAGE_EXECUTE_READWRITE, out uint oldProtect))
                throw new Exception("VirtualProtect failed on BaseViewHook.");

            var patch = new byte[HookLength];
            int rel = caveAddr - (AddrHook + 5);

            patch[0] = 0xE9;
            patch[1] = (byte)(rel & 0xFF);
            patch[2] = (byte)((rel >> 8) & 0xFF);
            patch[3] = (byte)((rel >> 16) & 0xFF);
            patch[4] = (byte)((rel >> 24) & 0xFF);

            Marshal.Copy(patch, 0, (IntPtr)AddrHook, HookLength);
            VirtualProtect((IntPtr)AddrHook, (UIntPtr)HookLength, oldProtect, out _);
        }

        private byte[] BuildCodeCave(int caveAddr)
        {
            var w = new X86Writer(caveAddr);

            EmitViewBlock(w, 0, 0x00, 0x05);
            EmitViewBlock(w, 1, 0x01, 0x06);
            EmitViewBlock(w, 2, 0x02, 0x07);
            EmitViewBlock(w, 3, 0x03, 0x08);

            w.PushImm8(0x00);
            int callSetViewId0a = w.CallRel32Placeholder();
            w.AddEspImm8(0x04);

            w.PushImm8(0x00);
            int callSetViewId0b = w.CallRel32Placeholder();

            w.PushImm8(0x3C);
            int callSet3C = w.CallRel32Placeholder();

            w.PushImm8(0x3E);
            int callSet3E = w.CallRel32Placeholder();

            w.PushImm8(0x3F);
            int callSet3F = w.CallRel32Placeholder();

            w.AddEspImm8(0x10);

            int jmpReturn = w.JmpRel32Placeholder();

            w.PatchCallRel32(callSetViewId0a, AddrSetViewId);
            w.PatchCallRel32(callSetViewId0b, AddrSetViewId);
            w.PatchCallRel32(callSet3C, AddrSetFlag);
            w.PatchCallRel32(callSet3E, AddrSetFlag);
            w.PatchCallRel32(callSet3F, AddrSetFlag);
            w.PatchJmpRel32(jmpReturn, AddrReturn);

            return w.ToArray();
        }

        private void EmitViewBlock(X86Writer w, int padOffset, byte playerIndex, byte viewId)
        {
            w.CmpBytePtrAbsImm8(PadFlags + padOffset, 0x00);
            int jeSkip = w.JeNearPlaceholder();

            w.PushImm8(playerIndex);
            int callSetViewPlayer = w.CallRel32Placeholder();

            w.PushImm8(viewId);
            int callSetViewId = w.CallRel32Placeholder();

            w.AddEspImm8(0x08);

            w.MovEcxImm(HudContext);
            int callHudCtx = w.CallRel32Placeholder();

            int callCalcFloat = w.CallRel32Placeholder();
            w.FstpDwordPtrEspDisp(0x04);
            int callApplyA = w.CallRel32Placeholder();
            int callApplyB = w.CallRel32Placeholder();

            w.PushImm8(0x01);
            w.MovEcxEdi();
            int callFinalize = w.CallRel32Placeholder();

            int after = w.Position;

            w.PatchJccRel32(jeSkip, after);
            w.PatchCallRel32(callSetViewPlayer, AddrSetViewPlayer);
            w.PatchCallRel32(callSetViewId, AddrSetViewId);
            w.PatchCallRel32(callHudCtx, AddrHudCtxCall);
            w.PatchCallRel32(callCalcFloat, AddrCalcFloat);
            w.PatchCallRel32(callApplyA, AddrApplyViewA);
            w.PatchCallRel32(callApplyB, AddrApplyViewB);
            w.PatchCallRel32(callFinalize, AddrFinalizeView);
        }
    }
}