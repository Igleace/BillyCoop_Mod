using BillyCoop.Hooks.Asm;
using BillyCoop.Memory;
using Reloaded.Mod.Interfaces;
using System;
using System.Runtime.InteropServices;

namespace BillyCoop.Hooks.View
{
    internal sealed class InitCamsHook
    {
        private readonly ILogger _logger;
        private readonly IModConfig _modConfig;
        private readonly CoopGlobals _globals;

        private IntPtr _codeCave = IntPtr.Zero;

        private const int AddrGetPlayerByIndex = 0x00447F20;
        private const int AddrBindPlayerCamera = 0x0040B500;
        private const int AddrGetCameraSlot = 0x0040AE70;
        private const int AddrTAniCreate = 0x0045D980;

        private const int PadFlags = 0x00645538;

        private const int AddrHook = 0x00437193;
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

        public InitCamsHook(ILogger logger, IModConfig modConfig, CoopGlobals globals)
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
                throw new Exception("VirtualAlloc InitCamsHook failed.");

            int caveAddr = _codeCave.ToInt32();
            var caveBytes = BuildCodeCave(caveAddr);

            Marshal.Copy(caveBytes, 0, _codeCave, caveBytes.Length);
            InstallEntryPatch(caveAddr);

            _logger.WriteLine($"[{_modConfig.ModId}] InitCamsHook @ 0x{caveAddr:X8}");
        }

        private void InstallEntryPatch(int caveAddr)
        {
            if (!VirtualProtect((IntPtr)AddrHook, (UIntPtr)HookLength, PAGE_EXECUTE_READWRITE, out uint oldProtect))
                throw new Exception("VirtualProtect failed on InitCamsHook.");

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

            EmitInitCamForPlayer(w, 1);
            EmitInitCamForPlayer(w, 2);
            EmitInitCamForPlayer(w, 3);

            int callTAniCreate = w.CallRel32Placeholder();
            w.Ret4();

            w.PatchCallRel32(callTAniCreate, AddrTAniCreate);

            return w.ToArray();
        }

        private void EmitInitCamForPlayer(X86Writer w, int playerIndex)
        {
            w.CmpBytePtrAbsImm8(PadFlags + playerIndex, 0x00);
            int jeSkip = w.JeNearPlaceholder();

            w.PushImm32(playerIndex);
            int callGetPlayer1 = w.CallRel32Placeholder();
            w.AddEspImm8(0x04);
            w.TestEaxEax();
            int jeSkip2 = w.JeNearPlaceholder();

            w.MovBytePtrEaxDispImm8(0x24, (byte)playerIndex);

            w.PushImm32(playerIndex);
            int callGetPlayer2 = w.CallRel32Placeholder();
            w.PushEax();
            w.PushImm32(playerIndex);
            int callBindCamera = w.CallRel32Placeholder();

            w.PushImm32(playerIndex);
            int callGetCameraSlot = w.CallRel32Placeholder();
            w.AddEspImm8(0x10);
            w.TestEaxEax();
            int jeNoCam = w.JeNearPlaceholder();

            w.MovDwordPtrEaxDispImm32(0x44, 0x00002AAA);
            w.MovDwordPtrEaxDispImm32(0x50, unchecked((int)0x3F800000));
            w.MovDwordPtrEaxDispImm32(0x54, unchecked((int)0x47435000));

            int after = w.Position;

            w.PatchJccRel32(jeSkip, after);
            w.PatchCallRel32(callGetPlayer1, AddrGetPlayerByIndex);
            w.PatchJccRel32(jeSkip2, after);
            w.PatchCallRel32(callGetPlayer2, AddrGetPlayerByIndex);
            w.PatchCallRel32(callBindCamera, AddrBindPlayerCamera);
            w.PatchCallRel32(callGetCameraSlot, AddrGetCameraSlot);
            w.PatchJccRel32(jeNoCam, after);
        }
    }
}