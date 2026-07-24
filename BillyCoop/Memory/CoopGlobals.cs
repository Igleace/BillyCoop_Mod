using Reloaded.Mod.Interfaces;
using System;
using System.Runtime.InteropServices;

namespace BillyCoop.Memory
{
    internal sealed class CoopGlobals
    {
        private readonly ILogger _logger;
        private readonly IModConfig _modConfig;

        public IntPtr BaseAddress { get; }

        public const int Size = 256;

        public static class Offsets
        {
            public const int P2PosX = 0x00;
            public const int P2PosY = 0x04;
            public const int P2PosZ = 0x08;

            public const int P3PosX = 0x0C;
            public const int P3PosY = 0x10;
            public const int P3PosZ = 0x14;

            public const int P4PosX = 0x18;
            public const int P4PosY = 0x1C;
            public const int P4PosZ = 0x20;
        }

        private const uint MEM_COMMIT = 0x1000;
        private const uint MEM_RESERVE = 0x2000;
        private const uint PAGE_EXECUTE_READWRITE = 0x40;

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr VirtualAlloc(
            IntPtr lpAddress,
            UIntPtr dwSize,
            uint flAllocationType,
            uint flProtect);

        public CoopGlobals(ILogger logger, IModConfig modConfig)
        {
            _logger = logger;
            _modConfig = modConfig;

            BaseAddress = VirtualAlloc(
                IntPtr.Zero,
                (UIntPtr)Size,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE);

            if (BaseAddress == IntPtr.Zero)
                throw new Exception("VirtualAlloc CoopGlobals failed.");

            _logger.WriteLine($"[{_modConfig.ModId}] CoopGlobals @ 0x{BaseAddress.ToInt32():X8}");
        }

        public int AddressOf(int offset) => BaseAddress.ToInt32() + offset;

        public void WriteFloat(int offset, float value)
        {
            byte[] bytes = BitConverter.GetBytes(value);
            Marshal.Copy(bytes, 0, (IntPtr)AddressOf(offset), 4);
        }

        public float ReadFloat(int offset)
        {
            byte[] bytes = new byte[4];
            Marshal.Copy((IntPtr)AddressOf(offset), bytes, 0, 4);
            return BitConverter.ToSingle(bytes, 0);
        }
    }
}