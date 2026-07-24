using BillyCoop.Hooks.Asm;
using BillyCoop.Memory;
using Reloaded.Mod.Interfaces;
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

namespace BillyCoop.Hooks.Range
{
    internal sealed class CheckInRangeEneSpawnHook
    {
        private readonly ILogger _logger;
        private readonly IModConfig _modConfig;
        private readonly CoopGlobals _globals;

        private IntPtr _codeCave = IntPtr.Zero;

        private const int AddrNjSubVector = 0x00421C94;
        private const int AddrNjScalor2 = 0x0044E6FA;

        private const int PadP1 = 0x00645538;
        private const int PadP2 = 0x00645539;
        private const int PadP3 = 0x0064553A;
        private const int PadP4 = 0x0064553B;

        private const int AddrHook = 0x0047EC2F;
        private const int AddrFailRange = 0x0047EC7D;
        private const int AddrPassRange = 0x0047EC88;
        private const int HookLength = 5 + 4;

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

        public CheckInRangeEneSpawnHook(ILogger logger, IModConfig modConfig, CoopGlobals globals)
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
                throw new Exception("VirtualAlloc CheckInRangeEneSpawnHook failed.");

            int caveAddr = _codeCave.ToInt32();
            var caveBytes = BuildCodeCave(caveAddr);

            Marshal.Copy(caveBytes, 0, _codeCave, caveBytes.Length);
            InstallEntryPatch(caveAddr);

            _logger.WriteLine($"[{_modConfig.ModId}] CheckInRangeEneSpawnHook @ 0x{caveAddr:X8}");
        }

        private void InstallEntryPatch(int caveAddr)
        {
            if (!VirtualProtect((IntPtr)AddrHook, (UIntPtr)HookLength, PAGE_EXECUTE_READWRITE, out uint oldProtect))
                throw new Exception("VirtualProtect failed on CheckInRangeEneSpawnHook.");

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
            patch[8] = 0x90;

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

            EmitCheckP1(w, jnePasses);

            EmitCheckPX(w, jnePasses, PadP2, gP2PosX, gP2PosY, gP2PosZ, padMustExist: true);
            EmitCheckPX(w, jnePasses, PadP3, gP3PosX, gP3PosY, gP3PosZ, padMustExist: true);
            EmitCheckPX(w, jnePasses, PadP4, gP4PosX, gP4PosY, gP4PosZ, padMustExist: false);

            int failRangePos = w.Position;
            int jmpFail = w.JmpRel32Placeholder();

            int passRangePos = w.Position;
            int jmpPass = w.JmpRel32Placeholder();

            foreach (int jnePos in jnePasses)
                w.PatchJccRel32(jnePos, passRangePos);

            w.PatchJmpRel32(jmpFail, AddrFailRange);
            w.PatchJmpRel32(jmpPass, AddrPassRange);

            return w.ToArray();
        }

        private void EmitCheckP1(X86Writer w, List<int> jnePasses)
        {
            w.Bytes(0x8B, 0x5C, 0x24, 0x2C);
            w.Bytes(0x85, 0xDB);
            int jeCheckP2 = w.JeNearPlaceholder();

            EmitEnemyDelta(w, useOriginalPlayerCoords: true, playerPtrAbs: 0);

            int callSub = w.CallRel32Placeholder();
            w.LeaEaxEspDisp(0x14);
            w.PushEax();
            int callScalor = w.CallRel32Placeholder();
            w.FcompDwordPtrEdiDisp(0x0C);
            w.AddEspImm8(0x0C);
            w.FnstswAx();
            w.TestAhImm8(0x41);
            int jnePass = w.JneNearPlaceholder();
            jnePasses.Add(jnePass);

            int next = w.Position;
            w.PatchJccRel32(jeCheckP2, next);
            w.PatchCallRel32(callSub, AddrNjSubVector);
            w.PatchCallRel32(callScalor, AddrNjScalor2);
        }

        private void EmitCheckPX(
            X86Writer w,
            List<int> jnePasses,
            int padAddr,
            int posX, int posY, int posZ,
            bool padMustExist)
        {
            w.CmpBytePtrAbsImm8(padAddr, 0x00);
            int jeNextOrFail = w.JeNearPlaceholder();

            EmitEnemyDelta(w, useOriginalPlayerCoords: false, playerPtrAbs: posX);

            int callSub = w.CallRel32Placeholder();
            w.LeaEaxEspDisp(0x14);
            w.PushEax();
            int callScalor = w.CallRel32Placeholder();
            w.FcompDwordPtrEdiDisp(0x0C);
            w.AddEspImm8(0x0C);
            w.FnstswAx();
            w.TestAhImm8(0x41);
            int jnePass = w.JneNearPlaceholder();
            jnePasses.Add(jnePass);

            int next = w.Position;

            w.PatchJccRel32(jeNextOrFail, next);

            w.PatchCallRel32(callSub, AddrNjSubVector);
            w.PatchCallRel32(callScalor, AddrNjScalor2);
        }

        private void EmitEnemyDelta(X86Writer w, bool useOriginalPlayerCoords, int playerPtrAbs)
        {

            w.Bytes(0x8B, 0x06);
            w.LeaEcxEspDisp(0x18);
            w.PushEcx();
            w.Bytes(0x8B, 0xCE);
            w.CallDwordPtrEaxDisp(0x08); 
            w.MovEdxPtrEspDisp(0x18);
            w.MovEaxPtrEspDisp(0x1C);
            w.MovEcxPtrEspDisp(0x20);
            w.MovDwordPtrEspDispFromEdx(0x0C);
            w.Bytes(0x8D, 0x54, 0x24, 0x0C);

            if (useOriginalPlayerCoords)
            {
                w.PushEbx();
            }
            else
            {
                var b = BitConverter.GetBytes(playerPtrAbs);
                w.Bytes(0xBB, b[0], b[1], b[2], b[3]);
                w.PushEbx();
            }
            w.PushEdx();
            w.Bytes(0x89, 0x44, 0x24, 0x18);
            w.Bytes(0x89, 0x4C, 0x24, 0x1C);
        }
    }
}