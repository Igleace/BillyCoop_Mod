using BillyCoop.Hooks.Asm;
using BillyCoop.Memory;
using Reloaded.Mod.Interfaces;
using System;
using System.Runtime.InteropServices;

namespace BillyCoop.Hooks.Range
{
    internal sealed class CheckDistanceHook
    {
        private readonly ILogger _logger;
        private readonly IModConfig _modConfig;
        private readonly CoopGlobals _globals;

        private IntPtr _codeCave = IntPtr.Zero;

        private const int AddrEarlyCheck = 0x004E4FC0;
        private const int AddrDistanceP2P = 0x0047ECA2;

        private const int VanillaCheckPtr = 0x00648860;
        private const int VanillaCheckPos = 0x00648864;

        private const int PadP2 = 0x00645539;
        private const int PadP3 = 0x0064553A;
        private const int PadP4 = 0x0064553B;

        private const int AddrHook = 0x004479B0;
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

        public CheckDistanceHook(ILogger logger, IModConfig modConfig, CoopGlobals globals)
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
                throw new Exception("VirtualAlloc CheckDistanceHook failed.");

            int caveAddr = _codeCave.ToInt32();
            var caveBytes = BuildCodeCave(caveAddr);

            Marshal.Copy(caveBytes, 0, _codeCave, caveBytes.Length);
            InstallEntryPatch(caveAddr);

            _logger.WriteLine($"[{_modConfig.ModId}] CheckDistanceHook @ 0x{caveAddr:X8}");
        }

        private void InstallEntryPatch(int caveAddr)
        {
            if (!VirtualProtect((IntPtr)AddrHook, (UIntPtr)HookLength, PAGE_EXECUTE_READWRITE, out uint oldProtect))
                throw new Exception("VirtualProtect failed on CheckDistanceHook.");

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
            int gP2PosX = _globals.AddressOf(CoopGlobals.Offsets.P2PosX);
            int gP3PosX = _globals.AddressOf(CoopGlobals.Offsets.P3PosX);
            int gP4PosX = _globals.AddressOf(CoopGlobals.Offsets.P4PosX);

            var w = new X86Writer(caveAddr);

            int callEarlyCheck = w.CallRel32Placeholder();
            w.TestEaxEax();
            int jneInRange0 = w.JneNearPlaceholder();

            w.MovEaxAbs(VanillaCheckPtr);
            w.TestEaxEax();
            int jeInRange0 = w.JeNearPlaceholder();

            EmitDistanceCheck(w, VanillaCheckPos, padAddr: null);
            int jnpInRange1 = w.JnpNearPlaceholder();

            EmitDistanceCheck(w, gP2PosX, PadP2);
            int jnpInRange2 = w.JnpNearPlaceholder();

            EmitDistanceCheck(w, gP3PosX, PadP3);
            int jnpInRange3 = w.JnpNearPlaceholder();

            EmitDistanceCheck(w, gP4PosX, PadP4);
            int jnpInRange4 = w.JnpNearPlaceholder();

            int notInRange = w.Position;
            w.XorEaxEax();
            w.Ret8();

            int inRange = w.Position;
            w.MovEaxImm32(1);
            w.Ret8();

            w.PatchCallRel32(callEarlyCheck, AddrEarlyCheck);
            w.PatchJccRel32(jneInRange0, inRange);
            w.PatchJccRel32(jeInRange0, inRange);
            w.PatchJccRel32(jnpInRange1, inRange);
            w.PatchJccRel32(jnpInRange2, inRange);
            w.PatchJccRel32(jnpInRange3, inRange);
            w.PatchJccRel32(jnpInRange4, inRange);

            return w.ToArray();
        }

        private void EmitDistanceCheck(X86Writer w, int posAddr, int? padAddr)
        {
            if (padAddr.HasValue)
            {
                w.CmpBytePtrAbsImm8(padAddr.Value, 0x00);
                int jeSkip = w.JeNearPlaceholder();

                EmitDistanceCore(w, posAddr);

                int after = w.Position;
                w.PatchJccRel32(jeSkip, after);
            }
            else
            {
                EmitDistanceCore(w, posAddr);
            }
        }

        private void EmitDistanceCore(X86Writer w, int posAddr)
        {
            w.MovEaxPtrEspDisp(0x04);
            w.PushImm32(posAddr);
            w.PushEax();
            int callDistance = w.CallRel32Placeholder();
            w.FcompDwordPtrEspDisp(0x10);
            w.AddEspImm8(0x08);
            w.FnstswAx();
            w.TestAhImm8(0x41);

            w.PatchCallRel32(callDistance, AddrDistanceP2P);
        }
    }
}