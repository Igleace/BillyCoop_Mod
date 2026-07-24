using BillyCoop.Hooks.Asm;
using BillyCoop.Memory;
using Reloaded.Mod.Interfaces;
using System;
using System.Runtime.InteropServices;

namespace BillyCoop.Hooks.PlayerCreation
{
    internal sealed class CoopCreateHook
    {
        private readonly ILogger _logger;
        private readonly IModConfig _modConfig;
        private readonly CoopGlobals _globals;

        private IntPtr _codeCave = IntPtr.Zero;

        private const int AddrSpawnPlayer = 0x00448FA0;
        private const int AddrInitPlayerBlock = 0x00437271;
        private const int AddrReturnInit = 0x0043729B;

        private const int AddrGameManagerPtr = 0x00645990;
        private const int AddrPadFlags = 0x00645538;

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

        public CoopCreateHook(ILogger logger, IModConfig modConfig, CoopGlobals globals)
        {
            _logger = logger;
            _modConfig = modConfig;
            _globals = globals;
        }

        public void Install()
        {
            _codeCave = VirtualAlloc(
                IntPtr.Zero,
                (UIntPtr)0x400,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE);

            if (_codeCave == IntPtr.Zero)
                throw new Exception("VirtualAlloc CoopCreateHook failed.");

            int caveAddr = _codeCave.ToInt32();
            var caveBytes = BuildCodeCave(caveAddr);

            Marshal.Copy(caveBytes, 0, _codeCave, caveBytes.Length);
            InstallEntryPatch(caveAddr);

            _logger.WriteLine($"[{_modConfig.ModId}] CoopCreateHook @ 0x{caveAddr:X8}");
        }

        private void InstallEntryPatch(int caveAddr)
        {
            if (!VirtualProtect((IntPtr)AddrInitPlayerBlock, (UIntPtr)HookLength, PAGE_EXECUTE_READWRITE, out uint oldProtect))
                throw new Exception("VirtualProtect failed on CoopCreateHook.");

            var patch = new byte[HookLength];
            int rel = caveAddr - (AddrInitPlayerBlock + 5);

            patch[0] = 0xE9;
            patch[1] = (byte)(rel & 0xFF);
            patch[2] = (byte)((rel >> 8) & 0xFF);
            patch[3] = (byte)((rel >> 16) & 0xFF);
            patch[4] = (byte)((rel >> 24) & 0xFF);
            patch[5] = 0x90;

            Marshal.Copy(patch, 0, (IntPtr)AddrInitPlayerBlock, HookLength);
            VirtualProtect((IntPtr)AddrInitPlayerBlock, (UIntPtr)HookLength, oldProtect, out _);
        }

        private byte[] BuildCodeCave(int caveAddr)
        {
            var w = new X86Writer(caveAddr);

            w.Pushad();

            w.MovAlPtrEsiDisp(0x0D);
            w.CmpAlImm(0x04);
            int jneCharNot4 = w.JneNearPlaceholder();

            w.XorEaxEax();
            int jmpHaveChar = w.JmpRel32Placeholder();

            int charNot4 = w.Position;
            w.MovzxEaxAl();

            int haveChar = w.Position;
            w.MovEbxEax();

            w.XorEdxEdx();

            int spawnLoop = w.Position;
            w.CmpEdxImm8(0x04);
            int jgeEndSpawn = w.JgeNearPlaceholder();

            w.MovAlAbsPlusEdx(AddrPadFlags);
            w.TestAlAl();
            int jzNextSlot = w.JeNearPlaceholder();

            w.PushEdx();

            w.MovEaxAbs(AddrGameManagerPtr);
            w.PushImm32(1);
            w.PushEbx();
            w.PushEdx();
            w.PushEax();
            int callSpawnPlayer = w.CallRel32Placeholder();
            w.AddEspImm8(0x10);

            w.PopEdx();

            int nextSlot = w.Position;
            w.IncEdx();
            int jmpSpawnLoop = w.JmpRel32Placeholder();

            int endSpawn = w.Position;
            w.Popad();
            int jmpReturn = w.JmpRel32Placeholder();

            w.PatchJccRel32(jneCharNot4, charNot4);
            w.PatchJmpRel32(jmpHaveChar, caveAddr + haveChar);
            w.PatchJccRel32(jgeEndSpawn, endSpawn);
            w.PatchJccRel32(jzNextSlot, nextSlot);
            w.PatchJmpRel32(jmpSpawnLoop, caveAddr + spawnLoop);
            w.PatchCallRel32(callSpawnPlayer, AddrSpawnPlayer);
            w.PatchJmpRel32(jmpReturn, AddrReturnInit);

            return w.ToArray();
        }
    }
}