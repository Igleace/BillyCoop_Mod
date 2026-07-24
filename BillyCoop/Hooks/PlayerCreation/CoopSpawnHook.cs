using BillyCoop.Hooks.Asm;
using BillyCoop.Memory;
using Reloaded.Mod.Interfaces;
using System;
using System.Runtime.InteropServices;

namespace BillyCoop.Hooks.PlayerCreation
{
    internal sealed class CoopSpawnHook
    {
        private readonly ILogger _logger;
        private readonly IModConfig _modConfig;
        private readonly CoopGlobals _globals;

        private IntPtr _codeCave = IntPtr.Zero;

        private const int AddrSpawnPlayer = 0x00448FA0;
        private const int AddrInitPlayerIntermediate = 0x00436E30;
        private const int HookLength = 13;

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

        public CoopSpawnHook(ILogger logger, IModConfig modConfig, CoopGlobals globals)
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
                throw new Exception("VirtualAlloc CoopSpawnHook failed.");

            int caveAddr = _codeCave.ToInt32();
            var caveBytes = BuildCodeCave(caveAddr);

            Marshal.Copy(caveBytes, 0, _codeCave, caveBytes.Length);
            InstallEntryPatch(caveAddr);

            _logger.WriteLine($"[{_modConfig.ModId}] CoopSpawnHook @ 0x{caveAddr:X8}");
        }

        private void InstallEntryPatch(int caveAddr)
        {
            if (!VirtualProtect((IntPtr)AddrInitPlayerIntermediate, (UIntPtr)HookLength, PAGE_EXECUTE_READWRITE, out uint oldProtect))
                throw new Exception("VirtualProtect failed on CoopSpawnHook.");

            var patch = new byte[HookLength];
            int rel = caveAddr - (AddrInitPlayerIntermediate + 5);

            patch[0] = 0xE9;
            patch[1] = (byte)(rel & 0xFF);
            patch[2] = (byte)((rel >> 8) & 0xFF);
            patch[3] = (byte)((rel >> 16) & 0xFF);
            patch[4] = (byte)((rel >> 24) & 0xFF);

            for (int i = 5; i < HookLength; i++)
                patch[i] = 0x90;

            Marshal.Copy(patch, 0, (IntPtr)AddrInitPlayerIntermediate, HookLength);
            VirtualProtect((IntPtr)AddrInitPlayerIntermediate, (UIntPtr)HookLength, oldProtect, out _);
        }

        private byte[] BuildCodeCave(int caveAddr)
        {
            var w = new X86Writer(caveAddr);

            w.Pushad();

            w.MovAlPtrEcxDisp(0x0D);
            w.CmpAlImm(0x04);
            int jneCharNot4 = w.JneShortPlaceholder();
            w.MovAlImm(0x00);

            int charNot4 = w.Position;
            w.MovzxEbxAl();

            w.MovEcxAbs(0x00645990);
            w.XorEdxEdx();

            int spawnLoop = w.Position;
            w.CmpEdxImm8(0x04);
            int jgeEndSpawn = w.JgeShortPlaceholder();

            w.MovAlAbsPlusEdx(0x00645538);
            w.TestAlAl();
            int jzNextSlot = w.JzShortPlaceholder();

            w.PushEdx();
            w.MovEcxAbs(0x00645990);
            w.PushImm32(1);
            w.PushEbx();
            w.PushEdx();
            w.PushEcx();
            int callSpawnPlayer = w.CallRel32Placeholder();
            w.AddEspImm8(0x10);
            w.PopEdx();

            int nextSlot = w.Position;
            w.IncEdx();
            int jmpSpawnLoop = w.JmpShortPlaceholder();

            int endSpawn = w.Position;
            w.Popad();
            w.Ret4();

            w.PatchRel8(jneCharNot4, charNot4);
            w.PatchRel8(jgeEndSpawn, endSpawn);
            w.PatchRel8(jzNextSlot, nextSlot);
            w.PatchRel8(jmpSpawnLoop, spawnLoop);
            w.PatchCallRel32(callSpawnPlayer, AddrSpawnPlayer);

            return w.ToArray();
        }
    }
}