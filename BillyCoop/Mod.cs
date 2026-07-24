using BillyCoop.Configuration;
using BillyCoop.Hooks.PlayerCreation;
using BillyCoop.Hooks.PlayerPos;
using BillyCoop.Hooks.Range;
using BillyCoop.Hooks.View;
using BillyCoop.Memory;
using BillyCoop.Template;
using Reloaded.Mod.Interfaces;
using System;

namespace BillyCoop
{
    public unsafe class Mod : ModBase
    {
        private readonly ILogger _logger;
        private readonly IModConfig _modConfig;
        private Config _configuration;

        private readonly CoopGlobals _globals;

        public Mod(ModContext context)
        {
            _logger = context.Logger;
            _modConfig = context.ModConfig;
            _configuration = context.Configuration;

            _globals = new CoopGlobals(_logger, _modConfig);

            InstallHook(nameof(CoopSpawnHook), () => new CoopSpawnHook(_logger, _modConfig, _globals).Install());
            InstallHook(nameof(CoopRespawnHook), () => new CoopRespawnHook(_logger, _modConfig, _globals).Install());
            InstallHook(nameof(CoopCreateHook), () => new CoopCreateHook(_logger, _modConfig, _globals).Install());
            InstallHook(nameof(SetSpawnCoordsHook), () => new SetSpawnCoordsHook(_logger, _modConfig, _globals).Install());
            InstallHook(nameof(StorePlayerPosInGlobalsHook), () => new StorePlayerPosInGlobalsHook(_logger, _modConfig, _globals).Install());
            InstallHook(nameof(InitViewPortHook), () => new InitViewPortHook(_logger, _modConfig, _globals).Install());
            InstallHook(nameof(InitCamsHook), () => new InitCamsHook(_logger, _modConfig, _globals).Install());
            InstallHook(nameof(CheckDistanceHook), () => new CheckDistanceHook(_logger, _modConfig, _globals).Install());
            InstallHook(nameof(CheckInRangeObjSpawnHook), () => new CheckInRangeObjSpawnHook(_logger, _modConfig, _globals).Install());
            InstallHook(nameof(CheckInRangeEneSpawnHook), () => new CheckInRangeEneSpawnHook(_logger, _modConfig, _globals).Install());
            InstallHook(nameof(BaseViewHook), () => new BaseViewHook(_logger, _modConfig, _globals).Install());
            InstallHook(nameof(OrangeViewHook), () => new OrangeViewHook(_logger, _modConfig, _globals).Install());
            InstallHook(nameof(OrangeBossViewHook), () => new OrangeBossViewHook(_logger, _modConfig, _globals).Install());
            InstallHook(nameof(DeactivateShadowOrangeHook), () => new DeactivateShadowOrangeHook(_logger, _modConfig, _globals).Install());

            _logger.WriteLine($"[{_modConfig.ModId}] BillyCoop initialized.");
        }

        private void InstallHook(string hookName, Action installAction)
        {
            try
            {
                installAction();
            }
            catch (Exception ex)
            {
                _logger.WriteLine($"[{_modConfig.ModId}] {hookName} failed: {ex}");
            }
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