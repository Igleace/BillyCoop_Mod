using BillyCoop.Configuration;
using BillyCoop.Template;
using Reloaded.Mod.Interfaces;
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

namespace BillyCoop
{
    public unsafe class Mod : ModBase
    {
        private readonly ILogger _logger;
        private readonly IModConfig _modConfig;
        private Config _configuration;

        private const int AddrSpawnPlayer = 0x00448FA0;
        private const int AddrInitPlayerIntermediate = 0x00436E30;
        private const int HookLength = 13;

        private IntPtr _codeCave = IntPtr.Zero;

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

        public Mod(ModContext context)
        {
            _logger = context.Logger;
            _modConfig = context.ModConfig;
            _configuration = context.Configuration;

            InstallCodeCave();
            _logger.WriteLine($"[{_modConfig.ModId}] CE-faithful code cave installed.");
        }

        private void InstallCodeCave()
        {
            _codeCave = VirtualAlloc(
                IntPtr.Zero,
                (UIntPtr)0x800,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE);

            if (_codeCave == IntPtr.Zero)
                throw new Exception("VirtualAlloc code cave failed.");

            int caveAddr = _codeCave.ToInt32();
            var caveBytes = BuildCodeCave(caveAddr);

            Marshal.Copy(caveBytes, 0, _codeCave, caveBytes.Length);
            InstallEntryPatch(caveAddr);

            _logger.WriteLine($"[{_modConfig.ModId}] code cave @ 0x{caveAddr:X8}");
        }

        private void InstallEntryPatch(int caveAddr)
        {
            uint oldProtect;
            if (!VirtualProtect((IntPtr)AddrInitPlayerIntermediate, (UIntPtr)HookLength, PAGE_EXECUTE_READWRITE, out oldProtect))
                throw new Exception("VirtualProtect failed on hook site.");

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
            var code = new List<byte>();

            void B(params byte[] bytes) => code.AddRange(bytes);

            void Pushad() => B(0x60);
            void Popad() => B(0x61);
            void Ret4() => B(0xC2, 0x04, 0x00);

            void MovAlPtrEcxDisp(byte disp) => B(0x8A, 0x41, disp);
            void CmpAlImm(byte imm) => B(0x3C, imm);
            void JnePlaceholder(out int pos) { pos = code.Count; B(0x75, 0x00); }
            void JgePlaceholder(out int pos) { pos = code.Count; B(0x7D, 0x00); }
            void JzPlaceholder(out int pos) { pos = code.Count; B(0x74, 0x00); }
            void JmpShortPlaceholder(out int pos) { pos = code.Count; B(0xEB, 0x00); }

            void MovAlImm(byte imm) => B(0xB0, imm);
            void MovzxEbxAl() => B(0x0F, 0xB6, 0xD8);
            void MovEcxAbs(int addr) => B(0x8B, 0x0D, BitConverter.GetBytes(addr)[0], BitConverter.GetBytes(addr)[1], BitConverter.GetBytes(addr)[2], BitConverter.GetBytes(addr)[3]);
            void XorEdxEdx() => B(0x31, 0xD2);
            void CmpEdxImm8(byte imm) => B(0x83, 0xFA, imm);

            void MovAlAbsPlusEdx(int addr)
            {
                B(0x8A, 0x82,
                  BitConverter.GetBytes(addr)[0],
                  BitConverter.GetBytes(addr)[1],
                  BitConverter.GetBytes(addr)[2],
                  BitConverter.GetBytes(addr)[3]);
            }

            void TestAlAl() => B(0x84, 0xC0);
            void PushEdx() => B(0x52);
            void PushImm32(int value) => B(0x68, BitConverter.GetBytes(value)[0], BitConverter.GetBytes(value)[1], BitConverter.GetBytes(value)[2], BitConverter.GetBytes(value)[3]);
            void PushEbx() => B(0x53);
            void PushEcx() => B(0x51);
            void AddEspImm8(byte imm) => B(0x83, 0xC4, imm);
            void PopEdx() => B(0x5A);
            void IncEdx() => B(0x42);

            void CallRel32Placeholder(out int pos)
            {
                pos = code.Count;
                B(0xE8, 0, 0, 0, 0);
            }

            Pushad();

            MovAlPtrEcxDisp(0x0D);
            CmpAlImm(0x04);
            JnePlaceholder(out int jneCharNot4);
            MovAlImm(0x00);

            int charNot4 = code.Count;
            MovzxEbxAl();

            MovEcxAbs(0x00645990);
            XorEdxEdx();

            int spawnLoop = code.Count;
            CmpEdxImm8(0x04);
            JgePlaceholder(out int jgeEndSpawn);

            MovAlAbsPlusEdx(0x00645538);
            TestAlAl();
            JzPlaceholder(out int jzNextSlot);

            PushEdx();
            MovEcxAbs(0x00645990);
            PushImm32(1);
            PushEbx();
            PushEdx();
            PushEcx();
            CallRel32Placeholder(out int callSpawnPlayer);
            AddEspImm8(0x10);
            PopEdx();

            int nextSlot = code.Count;
            IncEdx();
            JmpShortPlaceholder(out int jmpSpawnLoop);

            int endSpawn = code.Count;
            Popad();
            Ret4();

            PatchRel8(code, jneCharNot4, charNot4);
            PatchRel8(code, jgeEndSpawn, endSpawn);
            PatchRel8(code, jzNextSlot, nextSlot);
            PatchRel8(code, jmpSpawnLoop, spawnLoop);
            PatchCallRel32(code, caveAddr, callSpawnPlayer, AddrSpawnPlayer);

            return code.ToArray();
        }

        private static void PatchRel8(List<byte> code, int jccPos, int targetPos)
        {
            int rel = targetPos - (jccPos + 2);
            if (rel < sbyte.MinValue || rel > sbyte.MaxValue)
                throw new Exception($"rel8 out of range: from {jccPos:X} to {targetPos:X}");

            code[jccPos + 1] = unchecked((byte)(sbyte)rel);
        }

        private static void PatchCallRel32(List<byte> code, int caveAddr, int callPos, int targetAddr)
        {
            int nextIp = caveAddr + callPos + 5;
            int rel = targetAddr - nextIp;
            var bytes = BitConverter.GetBytes(rel);

            code[callPos + 1] = bytes[0];
            code[callPos + 2] = bytes[1];
            code[callPos + 3] = bytes[2];
            code[callPos + 4] = bytes[3];
        }
        public override void ConfigurationUpdated(Config configuration)
        {
            _configuration = configuration;
        }

#pragma warning disable CS8618
        public Mod() { }
#pragma warning restore CS8618
    }
}