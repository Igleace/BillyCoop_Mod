using System;
using System.Collections.Generic;

namespace BillyCoop.Hooks.Asm
{
    internal sealed class X86Writer
    {
        private readonly List<byte> _code = new();
        private readonly int _baseAddr;

        public X86Writer(int baseAddr)
        {
            _baseAddr = baseAddr;
        }

        public int Position => _code.Count;

        public byte[] ToArray() => _code.ToArray();

        public void Byte(byte value) => _code.Add(value);

        public void Bytes(params byte[] values) => _code.AddRange(values);

        public void AddRange(byte[] values) => _code.AddRange(values);

        public void PadTo(int offset, byte value = 0x90)
        {
            while (_code.Count < offset)
                _code.Add(value);
        }

        public void Pushad() => Bytes(0x60);
        public void Popad() => Bytes(0x61);

        public void PushEax() => Bytes(0x50);
        public void PushEcx() => Bytes(0x51);
        public void PushEdx() => Bytes(0x52);
        public void PushEbx() => Bytes(0x53);
        public void PushEaxPtr() => Bytes(0xFF, 0x30);
        public void PushEaxValue() => Bytes(0x50);
        public void PushEaxRegister() => Bytes(0x50);
        public void PushImm8(byte value) => Bytes(0x6A, value);

        public void PushImm32(int value)
        {
            var b = BitConverter.GetBytes(value);
            Bytes(0x68, b[0], b[1], b[2], b[3]);
        }

        public void PushDwordPtrAbs(int addr)
        {
            var b = BitConverter.GetBytes(addr);
            Bytes(0xFF, 0x35, b[0], b[1], b[2], b[3]);
        }

        public void PopEdx() => Bytes(0x5A);
        public void PopEdi() => Bytes(0x5F);

        public void AddEspImm8(byte imm) => Bytes(0x83, 0xC4, imm);

        public void Ret() => Bytes(0xC3);
        public void Ret4() => Bytes(0xC2, 0x04, 0x00);
        public void Ret8() => Bytes(0xC2, 0x08, 0x00);
        public void XorEaxEax() => Bytes(0x31, 0xC0);
        public void XorEbxEbx() => Bytes(0x31, 0xDB);
        public void XorEdxEdx() => Bytes(0x31, 0xD2);

        public void IncEbx() => Bytes(0x43);
        public void IncEdx() => Bytes(0x42);

        public void NotEax() => Bytes(0xF7, 0xD0);
        public void AndEaxImm8(byte value) => Bytes(0x83, 0xE0, value);

        public void TestEaxEax() => Bytes(0x85, 0xC0);
        public void TestAlAl() => Bytes(0x84, 0xC0);
        public void TestAhImm8(byte imm) => Bytes(0xF6, 0xC4, imm);

        public void CmpAlImm(byte imm) => Bytes(0x3C, imm);
        public void CmpEbxImm8(byte imm) => Bytes(0x83, 0xFB, imm);
        public void CmpEdxImm8(byte imm) => Bytes(0x83, 0xFA, imm);

        public void MovDlImm(byte value) => Bytes(0xB2, value);
        public void MovAlImm(byte imm) => Bytes(0xB0, imm);

        public void MovzxEaxAl() => Bytes(0x0F, 0xB6, 0xC0);
        public void MovzxEbxAl() => Bytes(0x0F, 0xB6, 0xD8);

        public void MovEbxEax() => Bytes(0x8B, 0xD8);
        public void MovEcxEax() => Bytes(0x8B, 0xC8);
        public void MovEcxEdi() => Bytes(0x8B, 0xCF);
        public void MovEcxEsi() => Bytes(0x8B, 0xCE);
        public void MovEdxPtrEax() => Bytes(0x8B, 0x10);

        public void MovEaxImm32(int value)
        {
            var b = BitConverter.GetBytes(value);
            Bytes(0xB8, b[0], b[1], b[2], b[3]);
        }

        public void MovEcxImm(int value)
        {
            var b = BitConverter.GetBytes(value);
            Bytes(0xB9, b[0], b[1], b[2], b[3]);
        }

        public void MovEaxAbs(int addr)
        {
            var b = BitConverter.GetBytes(addr);
            Bytes(0xA1, b[0], b[1], b[2], b[3]);
        }

        public void MovAbsEax(int addr)
        {
            var b = BitConverter.GetBytes(addr);
            Bytes(0xA3, b[0], b[1], b[2], b[3]);
        }

        public void MovAbsEaxToDword(int addr)
        {
            var b = BitConverter.GetBytes(addr);
            Bytes(0xA3, b[0], b[1], b[2], b[3]);
        }

        public void MovEcxAbs(int addr)
        {
            var b = BitConverter.GetBytes(addr);
            Bytes(0x8B, 0x0D, b[0], b[1], b[2], b[3]);
        }

        public void MovzxEaxBytePtrAbs(int addr)
        {
            var b = BitConverter.GetBytes(addr);
            Bytes(0x0F, 0xB6, 0x05, b[0], b[1], b[2], b[3]);
        }

        public void MovBytePtrAbsImm8(int addr, byte value)
        {
            var b = BitConverter.GetBytes(addr);
            Bytes(0xC6, 0x05, b[0], b[1], b[2], b[3], value);
        }

        public void MovAbsEdxByte(int addr)
        {
            var b = BitConverter.GetBytes(addr);
            Bytes(0x88, 0x15, b[0], b[1], b[2], b[3]);
        }

        public void AddBytePtrAbsAl(int addr)
        {
            var b = BitConverter.GetBytes(addr);
            Bytes(0x00, 0x05, b[0], b[1], b[2], b[3]);
        }

        public void CmpBytePtrAbsImm8(int addr, byte value)
        {
            var b = BitConverter.GetBytes(addr);
            Bytes(0x80, 0x3D, b[0], b[1], b[2], b[3], value);
        }

        public void CmpDwordPtrAbsImm8(int addr, byte value)
        {
            var b = BitConverter.GetBytes(addr);
            Bytes(0x83, 0x3D, b[0], b[1], b[2], b[3], value);
        }

        public void MovAlAbsPlusEdx(int addr)
        {
            var b = BitConverter.GetBytes(addr);
            Bytes(0x8A, 0x82, b[0], b[1], b[2], b[3]);
        }

        public void MovAlPtrEcxDisp(byte disp) => Bytes(0x8A, 0x41, disp);
        public void MovAlPtrEsiDisp(byte disp) => Bytes(0x8A, 0x46, disp);

        public void MovEaxPtrEsiDisp(byte disp) => Bytes(0x8B, 0x46, disp);
        public void MovEcxPtrEsiDisp(byte disp) => Bytes(0x8B, 0x4E, disp);
        public void MovEdxPtrEsiDisp(byte disp) => Bytes(0x8B, 0x56, disp);

        public void MovzxEcxBytePtrEsiDisp(byte disp) => Bytes(0x0F, 0xB6, 0x4E, disp);

        public void MovBytePtrEaxDispImm8(byte disp, byte value)
            => Bytes(0xC6, 0x40, disp, value);

        public void MovDwordPtrEaxDispImm32(byte disp, int value)
        {
            var b = BitConverter.GetBytes(value);
            Bytes(0xC7, 0x40, disp, b[0], b[1], b[2], b[3]);
        }

        public void FldDwordPtrEax() => Bytes(0xD9, 0x00);
        public void FldDwordPtrEaxDisp(byte disp) => Bytes(0xD9, 0x40, disp);

        public void CallDwordPtrEaxDisp(byte disp) => Bytes(0xFF, 0x50, disp);
        public void CallDwordPtrEdxDisp(byte disp) => Bytes(0xFF, 0x52, disp);

        public void MovEaxPtrEspDisp(byte disp) => Bytes(0x8B, 0x44, 0x24, disp);
        public void MovEcxPtrEspDisp(byte disp) => Bytes(0x8B, 0x4C, 0x24, disp);
        public void MovEdxPtrEspDisp(byte disp) => Bytes(0x8B, 0x54, 0x24, disp);

        public void MovDwordPtrEspDispFromEcx(byte disp) => Bytes(0x89, 0x4C, 0x24, disp);
        public void MovDwordPtrEspDispFromEdx(byte disp) => Bytes(0x89, 0x54, 0x24, disp);

        public void LeaEaxEspDisp(byte disp) => Bytes(0x8D, 0x44, 0x24, disp);
        public void LeaEcxEspDisp(byte disp) => Bytes(0x8D, 0x4C, 0x24, disp);

        public void FldDwordAbs(int addr)
        {
            var b = BitConverter.GetBytes(addr);
            Bytes(0xD9, 0x05, b[0], b[1], b[2], b[3]);
        }

        public void FaddDwordAbs(int addr)
        {
            var b = BitConverter.GetBytes(addr);
            Bytes(0xD8, 0x05, b[0], b[1], b[2], b[3]);
        }

        public void FstpDwordAbs(int addr)
        {
            var b = BitConverter.GetBytes(addr);
            Bytes(0xD9, 0x1D, b[0], b[1], b[2], b[3]);
        }

        public void FstpDwordPtrAbs(int addr)
        {
            var b = BitConverter.GetBytes(addr);
            Bytes(0xD9, 0x1D, b[0], b[1], b[2], b[3]);
        }

        public void FstpDwordPtrEspDisp(byte disp) => Bytes(0xD9, 0x5C, 0x24, disp);
        public void FcompDwordPtrEspDisp(byte disp) => Bytes(0xD8, 0x5C, 0x24, disp);
        public void FcompDwordPtrEdiDisp(byte disp) => Bytes(0xD8, 0x5F, disp);
        public void FnstswAx() => Bytes(0xDF, 0xE0);

        public int CallRel32Placeholder()
        {
            int pos = Position;
            Bytes(0xE8, 0, 0, 0, 0);
            return pos;
        }

        public int JmpRel32Placeholder()
        {
            int pos = Position;
            Bytes(0xE9, 0, 0, 0, 0);
            return pos;
        }

        public int JeNearPlaceholder()
        {
            int pos = Position;
            Bytes(0x0F, 0x84, 0, 0, 0, 0);
            return pos;
        }

        public int JneNearPlaceholder()
        {
            int pos = Position;
            Bytes(0x0F, 0x85, 0, 0, 0, 0);
            return pos;
        }

        public int JlNearPlaceholder()
        {
            int pos = Position;
            Bytes(0x0F, 0x8C, 0, 0, 0, 0);
            return pos;
        }

        public int JgeNearPlaceholder()
        {
            int pos = Position;
            Bytes(0x0F, 0x8D, 0, 0, 0, 0);
            return pos;
        }

        public int JnpNearPlaceholder()
        {
            int pos = Position;
            Bytes(0x0F, 0x8B, 0, 0, 0, 0);
            return pos;
        }

        public int JneShortPlaceholder()
        {
            int pos = Position;
            Bytes(0x75, 0x00);
            return pos;
        }

        public int JgeShortPlaceholder()
        {
            int pos = Position;
            Bytes(0x7D, 0x00);
            return pos;
        }

        public int JzShortPlaceholder()
        {
            int pos = Position;
            Bytes(0x74, 0x00);
            return pos;
        }

        public int JmpShortPlaceholder()
        {
            int pos = Position;
            Bytes(0xEB, 0x00);
            return pos;
        }

        public void PatchCallRel32(int callPos, int targetAddr)
        {
            int nextIp = _baseAddr + callPos + 5;
            int rel = targetAddr - nextIp;
            var b = BitConverter.GetBytes(rel);

            _code[callPos + 1] = b[0];
            _code[callPos + 2] = b[1];
            _code[callPos + 3] = b[2];
            _code[callPos + 4] = b[3];
        }

        public void PatchJmpRel32(int jmpPos, int targetAddr)
        {
            int nextIp = _baseAddr + jmpPos + 5;
            int rel = targetAddr - nextIp;
            var b = BitConverter.GetBytes(rel);

            _code[jmpPos + 1] = b[0];
            _code[jmpPos + 2] = b[1];
            _code[jmpPos + 3] = b[2];
            _code[jmpPos + 4] = b[3];
        }

        public void PatchJmpRel32ToAddr(int jmpPos, int targetAddr)
        {
            int nextIp = _baseAddr + jmpPos + 5;
            int rel = targetAddr - nextIp;
            var b = BitConverter.GetBytes(rel);

            _code[jmpPos + 1] = b[0];
            _code[jmpPos + 2] = b[1];
            _code[jmpPos + 3] = b[2];
            _code[jmpPos + 4] = b[3];
        }

        public void PatchJccRel32(int jccPos, int targetPos)
        {
            int nextIp = _baseAddr + jccPos + 6;
            int targetAddr = _baseAddr + targetPos;
            int rel = targetAddr - nextIp;
            var b = BitConverter.GetBytes(rel);

            _code[jccPos + 2] = b[0];
            _code[jccPos + 3] = b[1];
            _code[jccPos + 4] = b[2];
            _code[jccPos + 5] = b[3];
        }

        public void PatchRel8(int jccPos, int targetPos)
        {
            int rel = targetPos - (jccPos + 2);

            if (rel < sbyte.MinValue || rel > sbyte.MaxValue)
                throw new Exception($"rel8 out of range: {jccPos:X} -> {targetPos:X}");

            _code[jccPos + 1] = unchecked((byte)(sbyte)rel);
        }
    }
}