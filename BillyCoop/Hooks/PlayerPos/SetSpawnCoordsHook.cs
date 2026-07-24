using BillyCoop.Hooks.Asm;
using BillyCoop.Memory;
using Reloaded.Mod.Interfaces;
using System;
using System.Runtime.InteropServices;

namespace BillyCoop.Hooks.PlayerPos
{
    internal sealed class SetSpawnCoordsHook
    {
        private readonly ILogger _logger;
        private readonly IModConfig _modConfig;
        private readonly CoopGlobals _globals;

        private IntPtr _codeCave = IntPtr.Zero;

        private const int AddrHook = 0x004371BC;
        private const int AddrReturn = 0x004371E4;
        private const int AddrGetPlayerSpawnTriplet = 0x00456E20;
        private const int AddrSetSpawnPoint = 0x00448D20;
        private const int AddrCall34DE0 = 0x00434DE0;

        private const int AddrSpawnPosX0 = 0x006488CC;
        private const int AddrSpawnPosY0 = 0x006488D0;
        private const int AddrSpawnPosZ0 = 0x006488D4;

        private const int HookLength = 15;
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

        public SetSpawnCoordsHook(ILogger logger, IModConfig modConfig, CoopGlobals globals)
        {
            _logger = logger;
            _modConfig = modConfig;
            _globals = globals;
        }

        public void Install()
        {
            _codeCave = VirtualAlloc(
                IntPtr.Zero,
                (UIntPtr)0x600,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE);

            if (_codeCave == IntPtr.Zero)
                throw new Exception("VirtualAlloc SetSpawnCoordsHook failed.");

            int caveAddr = _codeCave.ToInt32();
            var caveBytes = BuildCodeCave(caveAddr);

            Marshal.Copy(caveBytes, 0, _codeCave, caveBytes.Length);
            InstallEntryPatch(caveAddr);

            _logger.WriteLine($"[{_modConfig.ModId}] SetSpawnCoordsHook installed @ 0x{caveAddr:X8}");
        }

        private void InstallEntryPatch(int caveAddr)
        {
            if (!VirtualProtect((IntPtr)AddrHook, (UIntPtr)HookLength, PAGE_EXECUTE_READWRITE, out uint oldProtect))
                throw new Exception("VirtualProtect failed on SetSpawnCoordsHook.");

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
            var w = new X86Writer(caveAddr);

            int tmpSpawnAddr = caveAddr + 0x400;
            int plusTwentyAddr = caveAddr + 0x0B8;

            w.Pushad();
            w.XorEbxEbx();

            int loopStart = w.Position;

            w.PushEbx();
            w.PushImm32(tmpSpawnAddr);
            w.MovEcxPtrEsiDisp(0x18);
            int callGetTripletPos = w.CallRel32Placeholder();

            w.MovEaxAbs(tmpSpawnAddr + 0x00);
            w.TestEaxEax();
            int jne1 = w.JneNearPlaceholder();

            w.MovEaxAbs(tmpSpawnAddr + 0x04);
            w.TestEaxEax();
            int jne2 = w.JneNearPlaceholder();

            w.MovEaxAbs(tmpSpawnAddr + 0x08);
            w.TestEaxEax();
            int jne3 = w.JneNearPlaceholder();

            w.CmpEbxImm8(0x00);
            int je1 = w.JeNearPlaceholder();

            w.MovEaxAbs(AddrSpawnPosX0);
            w.MovAbsEax(tmpSpawnAddr + 0x00);

            w.MovEaxAbs(AddrSpawnPosY0);
            w.MovAbsEax(tmpSpawnAddr + 0x04);
            w.FldDwordAbs(tmpSpawnAddr + 0x04);
            w.FaddDwordAbs(plusTwentyAddr);
            w.FstpDwordAbs(tmpSpawnAddr + 0x04);

            w.MovEaxAbs(AddrSpawnPosZ0);
            w.MovAbsEax(tmpSpawnAddr + 0x08);

            int validSpawn = w.Position;

            w.MovEaxPtrEsiDisp(0x34);
            w.PushEax();
            w.PushImm32(tmpSpawnAddr);
            w.PushEbx();
            int callSetSpawnPointPos = w.CallRel32Placeholder();
            w.AddEspImm8(0x0C);

            w.IncEbx();
            w.CmpEbxImm8(0x04);
            int jl1 = w.JlNearPlaceholder();

            w.Popad();

            w.MovEdxPtrEsiDisp(0x14);
            w.PushEdx();
            int call34DE0Pos = w.CallRel32Placeholder();
            w.MovzxEcxBytePtrEsiDisp(0x0E);
            w.Bytes(0x89, 0x46, 0x44);
            w.Bytes(0x89, 0x48, 0x24);
            w.MovAlPtrEsiDisp(0x0D);
            w.AddEspImm8(0x04);

            int jmpReturnPos = w.JmpRel32Placeholder();

            w.PadTo(0x0B8);
            w.AddRange(BitConverter.GetBytes(20.0f));

            w.PadTo(0x400);
            for (int i = 0; i < 16; i++)
                w.Byte(0x00);

            w.PatchJccRel32(jne1, validSpawn);
            w.PatchJccRel32(jne2, validSpawn);
            w.PatchJccRel32(jne3, validSpawn);
            w.PatchJccRel32(je1, validSpawn);
            w.PatchJccRel32(jl1, loopStart);

            w.PatchCallRel32(callGetTripletPos, AddrGetPlayerSpawnTriplet);
            w.PatchCallRel32(callSetSpawnPointPos, AddrSetSpawnPoint);
            w.PatchCallRel32(call34DE0Pos, AddrCall34DE0);
            w.PatchJmpRel32(jmpReturnPos, AddrReturn);

            return w.ToArray();
        }
    }
}