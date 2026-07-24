using BillyCoop.Hooks.Asm;
using BillyCoop.Memory;
using Reloaded.Mod.Interfaces;
using System;
using System.Runtime.InteropServices;

namespace BillyCoop.Hooks.View
{
    internal sealed class InitViewPortHook
    {
        private readonly ILogger _logger;
        private readonly IModConfig _modConfig;
        private readonly CoopGlobals _globals;

        private IntPtr _codeCave = IntPtr.Zero;

        private const int NbOfPlayers = 0x006493F0;
        private const int PlayersViewports = 0x006493F4;
        private const int IsPlayer1InGame = 0x006493F8;
        private const int IsPlayer2InGame = 0x006493FC;
        private const int IsPlayer3InGame = 0x00649400;
        private const int IsPlayer4InGame = 0x00649404;
        private const int ViewportManager = 0x00649408;
        private const int ObjPlayRest = 0x0064940C;
        private const int HUDCoins = 0x00649410;
        private const int TAeObjCombo = 0x00649418;
        private const int AdventureHUDCtx = 0x006459A4;

        private const int Pad1 = 0x00645538;
        private const int Pad2 = 0x00645539;
        private const int Pad3 = 0x0064553A;
        private const int Pad4 = 0x0064553B;

        private const int AddrViewportInit = 0x0045B980;
        private const int AddrInitObjPlayRest = 0x00460390;
        private const int AddrInitHUDCoins = 0x0045FCB0;
        private const int AddrInitCombo = 0x00496710;

        private const int AddrHook = 0x0045B9F0;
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

        public InitViewPortHook(ILogger logger, IModConfig modConfig, CoopGlobals globals)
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
                throw new Exception("VirtualAlloc InitViewPortHook failed.");

            int caveAddr = _codeCave.ToInt32();
            var caveBytes = BuildCodeCave(caveAddr);

            Marshal.Copy(caveBytes, 0, _codeCave, caveBytes.Length);
            InstallEntryPatch(caveAddr);

            _logger.WriteLine($"[{_modConfig.ModId}] InitViewPortHook @ 0x{caveAddr:X8}");
        }

        private void InstallEntryPatch(int caveAddr)
        {
            if (!VirtualProtect((IntPtr)AddrHook, (UIntPtr)HookLength, PAGE_EXECUTE_READWRITE, out uint oldProtect))
                throw new Exception("VirtualProtect failed on InitViewPortHook.");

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

            w.MovBytePtrAbsImm8(NbOfPlayers, 0);

            w.MovzxEaxBytePtrAbs(Pad1);
            w.MovAbsEax(IsPlayer1InGame);
            w.AddBytePtrAbsAl(NbOfPlayers);

            w.MovzxEaxBytePtrAbs(Pad2);
            w.MovAbsEax(IsPlayer2InGame);
            w.AddBytePtrAbsAl(NbOfPlayers);

            w.MovzxEaxBytePtrAbs(Pad3);
            w.MovAbsEax(IsPlayer3InGame);
            w.AddBytePtrAbsAl(NbOfPlayers);

            w.MovzxEaxBytePtrAbs(Pad4);
            w.MovAbsEax(IsPlayer4InGame);
            w.AddBytePtrAbsAl(NbOfPlayers);

            w.MovBytePtrAbsImm8(PlayersViewports + 0, 0xFF);
            w.MovBytePtrAbsImm8(PlayersViewports + 1, 0xFF);
            w.MovBytePtrAbsImm8(PlayersViewports + 2, 0xFF);
            w.MovBytePtrAbsImm8(PlayersViewports + 3, 0xFF);

            w.XorEdxEdx();
            w.MovDlImm(0x02);

            w.CmpDwordPtrAbsImm8(IsPlayer1InGame, 0x00);
            int jeP0 = w.JeNearPlaceholder();
            w.MovAbsEdxByte(PlayersViewports + 0);
            w.IncEdx();
            int p0NotActive = w.Position;
            w.PatchJccRel32(jeP0, p0NotActive);

            w.CmpDwordPtrAbsImm8(IsPlayer2InGame, 0x00);
            int jeP1 = w.JeNearPlaceholder();
            w.MovAbsEdxByte(PlayersViewports + 1);
            w.IncEdx();
            int p1NotActive = w.Position;
            w.PatchJccRel32(jeP1, p1NotActive);

            w.CmpDwordPtrAbsImm8(IsPlayer3InGame, 0x00);
            int jeP2 = w.JeNearPlaceholder();
            w.MovAbsEdxByte(PlayersViewports + 2);
            w.IncEdx();
            int p2NotActive = w.Position;
            w.PatchJccRel32(jeP2, p2NotActive);

            w.CmpDwordPtrAbsImm8(IsPlayer4InGame, 0x00);
            int jeP3 = w.JeNearPlaceholder();
            w.MovAbsEdxByte(PlayersViewports + 3);
            w.IncEdx();
            int p3NotActive = w.Position;
            w.PatchJccRel32(jeP3, p3NotActive);

            w.PushImm32(2);
            int callViewportInit = w.CallRel32Placeholder();
            w.AddEspImm8(0x04);
            w.MovAbsEax(ViewportManager);

            w.PushDwordPtrAbs(AdventureHUDCtx);
            int callObjPlayRest = w.CallRel32Placeholder();
            w.AddEspImm8(0x04);
            w.MovAbsEax(ObjPlayRest);

            w.PushDwordPtrAbs(AdventureHUDCtx);
            int callHUDCoins = w.CallRel32Placeholder();
            w.AddEspImm8(0x04);
            w.MovAbsEax(HUDCoins);

            w.PushDwordPtrAbs(AdventureHUDCtx);
            int callCombo = w.CallRel32Placeholder();
            w.AddEspImm8(0x04);
            w.MovAbsEax(TAeObjCombo);

            w.Ret();

            w.PatchCallRel32(callViewportInit, AddrViewportInit);
            w.PatchCallRel32(callObjPlayRest, AddrInitObjPlayRest);
            w.PatchCallRel32(callHUDCoins, AddrInitHUDCoins);
            w.PatchCallRel32(callCombo, AddrInitCombo);

            return w.ToArray();
        }
    }
}