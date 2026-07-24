using BillyCoop.Hooks.Asm;
using BillyCoop.Memory;
using Reloaded.Mod.Interfaces;
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

namespace BillyCoop.Hooks.Range
{
    internal sealed class CheckInRangeObjSpawnHook
    {
        private readonly ILogger _logger;
        private readonly IModConfig _modConfig;
        private readonly CoopGlobals _globals;

        private IntPtr _codeCave = IntPtr.Zero;

        private const int AddrNjSubVector = 0x00421C94;
        private const int AddrNjScalor2 = 0x0044E6FA;

        private const int PadFlags = 0x00645538;

        private const int AddrHook = 0x0047EA83;
        private const int AddrFailRange = 0x0047EAC5;
        private const int AddrPassRange = 0x0047EAD0;
        private const int HookLength = 8;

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

        public CheckInRangeObjSpawnHook(ILogger logger, IModConfig modConfig, CoopGlobals globals)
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
                throw new Exception("VirtualAlloc CheckInRangeObjSpawnHook failed.");

            int caveAddr = _codeCave.ToInt32();
            var caveBytes = BuildCodeCave(caveAddr);

            Marshal.Copy(caveBytes, 0, _codeCave, caveBytes.Length);
            InstallEntryPatch(caveAddr);

            _logger.WriteLine($"[{_modConfig.ModId}] CheckInRangeObjSpawnHook @ 0x{caveAddr:X8}");
        }

        private void InstallEntryPatch(int caveAddr)
        {
            if (!VirtualProtect((IntPtr)AddrHook, (UIntPtr)HookLength, PAGE_EXECUTE_READWRITE, out uint oldProtect))
                throw new Exception("VirtualProtect failed on CheckInRangeObjSpawnHook.");

            var patch = new byte[HookLength];
            int rel = caveAddr - (AddrHook + 5);

            patch[0] = 0xE9;
            patch[1] = (byte)(rel & 0xFF);
            patch[2] = (byte)((rel >> 8) & 0xFF);
            patch[3] = (byte)((rel >> 16) & 0xFF);
            patch[4] = (byte)((rel >> 24) & 0xFF);
            patch[5] = 0x90;
            patch[6] = 0x90;
            patch[7] = 0x90;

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
            var jnePasses = new List<int>();

            EmitScalarCheckUsingOriginalCoords(w, jnePasses);
            EmitScalarCheckForPlayer(w, jnePasses, PadFlags + 1, gP2PosX, gP2PosY, gP2PosZ);
            EmitScalarCheckForPlayer(w, jnePasses, PadFlags + 2, gP3PosX, gP3PosY, gP3PosZ);
            EmitScalarCheckForPlayer(w, jnePasses, PadFlags + 3, gP4PosX, gP4PosY, gP4PosZ);

            int failRange = w.Position;
            int jmpFail = w.JmpRel32Placeholder();

            int passRange = w.Position;
            int jmpPass = w.JmpRel32Placeholder();

            foreach (int jnePos in jnePasses)
                w.PatchJccRel32(jnePos, passRange);

            w.PatchJmpRel32(jmpFail, AddrFailRange);
            w.PatchJmpRel32(jmpPass, AddrPassRange);

            return w.ToArray();
        }

        private void EmitScalarCheckUsingOriginalCoords(X86Writer w, List<int> jnePasses)
        {
            w.MovEaxPtrEspDisp(0x2C);
            w.TestEaxEax();
            int jeNext = w.JeNearPlaceholder();

            EmitDeltaSetupSequence(w, false, 0);

            int callSub = w.CallRel32Placeholder();
            w.LeaEcxEspDisp(0x14);
            w.PushEcx();
            int callScalor = w.CallRel32Placeholder();
            w.FcompDwordPtrEdiDisp(0x0C);
            w.AddEspImm8(0x0C);
            w.FnstswAx();
            w.TestAhImm8(0x41);
            int jnePass = w.JneNearPlaceholder();
            jnePasses.Add(jnePass);

            int next = w.Position;
            w.PatchJccRel32(jeNext, next);
            w.PatchCallRel32(callSub, AddrNjSubVector);
            w.PatchCallRel32(callScalor, AddrNjScalor2);
        }

        private void EmitScalarCheckForPlayer(
            X86Writer w,
            List<int> jnePasses,
            int padFlagAddr,
            int posX, int posY, int posZ)
        {
            w.CmpBytePtrAbsImm8(padFlagAddr, 0x00);
            int jeNext = w.JeNearPlaceholder();

            w.CmpDwordPtrAbsImm8(posX, 0x00);
            int jneSkipZeroX = w.JneNearPlaceholder();

            w.CmpDwordPtrAbsImm8(posY, 0x00);
            int jneSkipZeroY = w.JneNearPlaceholder();

            w.CmpDwordPtrAbsImm8(posZ, 0x00);
            int jeNextIfAllZero = w.JeNearPlaceholder();

            int skipZeroChecks = w.Position;

            EmitDeltaSetupSequence(w, true, posX);

            int callSub = w.CallRel32Placeholder();
            w.LeaEcxEspDisp(0x14);
            w.PushEcx();
            int callScalor = w.CallRel32Placeholder();
            w.FcompDwordPtrEdiDisp(0x0C);
            w.AddEspImm8(0x0C);
            w.FnstswAx();
            w.TestAhImm8(0x41);
            int jnePass = w.JneNearPlaceholder();
            jnePasses.Add(jnePass);

            int next = w.Position;

            w.PatchJccRel32(jeNext, next);
            w.PatchJccRel32(jneSkipZeroX, skipZeroChecks);
            w.PatchJccRel32(jneSkipZeroY, skipZeroChecks);
            w.PatchJccRel32(jeNextIfAllZero, next);

            w.PatchCallRel32(callSub, AddrNjSubVector);
            w.PatchCallRel32(callScalor, AddrNjScalor2);
        }

        private void EmitDeltaSetupSequence(X86Writer w, bool pushPosPtrImm, int posImm)
        {
            w.MovEdxPtrEspDisp(0x18);
            w.MovEcxPtrEspDisp(0x1C);

            if (pushPosPtrImm)
                w.PushImm32(posImm);
            else
                w.PushEax();

            w.MovDwordPtrEspDispFromEdx(0x10);
            w.MovEdxPtrEspDisp(0x24);
            w.LeaEaxEspDisp(0x10);
            w.PushEax();
            w.MovDwordPtrEspDispFromEcx(0x18);
            w.MovDwordPtrEspDispFromEdx(0x1C);
        }
    }
}