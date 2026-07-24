using BillyCoop.Hooks.Asm;
using BillyCoop.Memory;
using Reloaded.Mod.Interfaces;
using System;
using System.Runtime.InteropServices;

namespace BillyCoop.Hooks.PlayerPos
{
    internal sealed class StorePlayerPosInGlobalsBisHook
    {
        private readonly ILogger _logger;
        private readonly IModConfig _modConfig;
        private readonly CoopGlobals _globals;

        private IntPtr _codeCave = IntPtr.Zero;

        private const int AddrGetActiveObjectById = 0x00448D60;
        private const int AddrUpdatePlayerWorldPosition = 0x00411290;

        private const int AddrHook = 0x00456CC0;
        private const int AddrReturn = 0x00456CDE;
        private const int HookLength = 30;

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

        public StorePlayerPosInGlobalsBisHook(ILogger logger, IModConfig modConfig, CoopGlobals globals)
        {
            _logger = logger;
            _modConfig = modConfig;
            _globals = globals;
        }

        public void Install()
        {
            _codeCave = VirtualAlloc(
                IntPtr.Zero,
                (UIntPtr)0x800,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE);

            if (_codeCave == IntPtr.Zero)
                throw new Exception("VirtualAlloc StorePlayerPosInGlobalsBisHook failed.");

            int caveAddr = _codeCave.ToInt32();
            var caveBytes = BuildCodeCave(caveAddr);

            Marshal.Copy(caveBytes, 0, _codeCave, caveBytes.Length);
            InstallEntryPatch(caveAddr);

            _logger.WriteLine($"[{_modConfig.ModId}] StorePlayerPosInGlobalsBisHook @ 0x{caveAddr:X8}");
        }

        private void InstallEntryPatch(int caveAddr)
        {
            if (!VirtualProtect((IntPtr)AddrHook, (UIntPtr)HookLength, PAGE_EXECUTE_READWRITE, out uint oldProtect))
                throw new Exception("VirtualProtect failed on StorePlayerPosInGlobalsBisHook.");

            var patch = new byte[HookLength];
            int rel = caveAddr - (AddrHook + 5);

            patch[0] = 0xE9;
            patch[1] = (byte)(rel & 0xFF);
            patch[2] = (byte)((rel >> 8) & 0xFF);
            patch[3] = (byte)((rel >> 16) & 0xFF);
            patch[4] = (byte)((rel >> 24) & 0xFF);

            for (int i = 5; i < HookLength; i++)
                patch[i] = 0x90;

            Marshal.Copy(patch, 0, (IntPtr)AddrHook, HookLength);
            VirtualProtect((IntPtr)AddrHook, (UIntPtr)HookLength, oldProtect, out _);
        }

        private byte[] BuildCodeCave(int caveAddr)
        {
            int gP2PosX = _globals.AddressOf(CoopGlobals.Offsets.P2PosX);
            int gP2PosY = _globals.AddressOf(CoopGlobals.Offsets.P2PosY);
            int gP2PosZ = _globals.AddressOf(CoopGlobals.Offsets.P2PosZ);

            int gP3PosX = _globals.AddressOf(CoopGlobals.Offsets.P3PosX);
            int gP3PosY = _globals.AddressOf(CoopGlobals.Offsets.P3PosY);
            int gP3PosZ = _globals.AddressOf(CoopGlobals.Offsets.P3PosZ);

            int gP4PosX = _globals.AddressOf(CoopGlobals.Offsets.P4PosX);
            int gP4PosY = _globals.AddressOf(CoopGlobals.Offsets.P4PosY);
            int gP4PosZ = _globals.AddressOf(CoopGlobals.Offsets.P4PosZ);

            var w = new X86Writer(caveAddr);

            // P1: code original
            w.PushImm32(0);
            int callGetP1 = w.CallRel32Placeholder();
            w.AddEspImm8(0x04);
            w.TestEaxEax();
            int jzAfterP1 = w.JzShortPlaceholder();

            w.MovEdxPtrEax();
            w.MovEcxEax();
            w.CallDwordPtrEdxDisp(0x18);
            w.PushEax();
            int callUpdateWorldPos = w.CallRel32Placeholder();
            w.AddEspImm8(0x04);

            int afterP1 = w.Position;

            EmitStorePlayerPosition(w, 1, gP2PosX, gP2PosY, gP2PosZ);
            EmitStorePlayerPosition(w, 2, gP3PosX, gP3PosY, gP3PosZ);
            EmitStorePlayerPosition(w, 3, gP4PosX, gP4PosY, gP4PosZ);

            int jmpDone = w.JmpRel32Placeholder();

            w.PatchCallRel32(callGetP1, AddrGetActiveObjectById);
            w.PatchRel8(jzAfterP1, afterP1);
            w.PatchCallRel32(callUpdateWorldPos, AddrUpdatePlayerWorldPosition);
            w.PatchJmpRel32(jmpDone, AddrReturn);

            return w.ToArray();
        }

        private void EmitStorePlayerPosition(X86Writer w, int playerId, int posX, int posY, int posZ)
        {
            w.PushImm32(playerId);
            int callGetObject = w.CallRel32Placeholder();
            w.AddEspImm8(0x04);
            w.TestEaxEax();
            int jzAfter = w.JzShortPlaceholder();

            w.MovEdxPtrEax();
            w.MovEcxEax();
            w.CallDwordPtrEdxDisp(0x18);
            w.TestEaxEax();
            int jzAfter2 = w.JzShortPlaceholder();

            w.FldDwordPtrEax();
            w.FstpDwordPtrAbs(posX);

            w.FldDwordPtrEaxDisp(0x04);
            w.FstpDwordPtrAbs(posY);

            w.FldDwordPtrEaxDisp(0x08);
            w.FstpDwordPtrAbs(posZ);

            int after = w.Position;

            w.PatchCallRel32(callGetObject, AddrGetActiveObjectById);
            w.PatchRel8(jzAfter, after);
            w.PatchRel8(jzAfter2, after);
        }
    }
}