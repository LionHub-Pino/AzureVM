-- presets.lua
--
-- Predefined obfuscation presets for AzureVM v6.0.0 (Pure-Lua Clean-Room Engine).
-- AST pipeline design inspired by Prometheus (by levno-710).
-- Historical Luraph-named keys are retained as compatibility labels.
--
-- Supported pipeline steps (see src/azurevm/pipeline.lua):
--   - SplitStrings
--   - NumbersToExpressions
--   - MixedBooleanArithmetic
--   - OpaquePredicates
--   - DeepControlFlowFlattening (alias: ControlFlowFlattening)
--   - AzureVM (alias: Vmify)
--   - SafeRetryWrapper

local presets = {
	-- =====================================================================
	-- Minify: Minimal VM wrapper with low decoy overhead.
	-- =====================================================================
	["Minify"] = {
		LuaVersion = "Lua51",
		VarNamePrefix = "",
		NameGenerator = "MangledShuffled",
		PrettyPrint = false,
		Seed = 0,
		Steps = {
			{ Name = "AzureVM", Settings = { LuraphVersion = 14, DecoyDensity = 0.0 } },
		},
	},

	-- =====================================================================
	-- Vmify: Pure VM virtualization, zero IR transformation passes.
	-- =====================================================================
	["Vmify"] = {
		LuaVersion = "Lua51",
		VarNamePrefix = "",
		NameGenerator = "MangledShuffled",
		PrettyPrint = false,
		Seed = 0,
		Steps = {
			{ Name = "Vmify", Settings = { LuraphVersion = 14, DecoyDensity = 0.5 } },
		},
	},

	-- =====================================================================
	-- Weak: Light IR string splitting + baseline AzureVM mode 14.
	-- =====================================================================
	["Weak"] = {
		LuaVersion = "Lua51",
		VarNamePrefix = "",
		NameGenerator = "MangledShuffled",
		PrettyPrint = false,
		Seed = 0,
		Steps = {
			{ Name = "SplitStrings", Settings = {} },
			{ Name = "AzureVM", Settings = { LuraphVersion = 14, DecoyDensity = 0.5 } },
		},
	},

	-- =====================================================================
	-- Medium: Balanced IR transforms + AzureVM mode 14.
	-- =====================================================================
	["Medium"] = {
		LuaVersion = "Lua51",
		VarNamePrefix = "",
		NameGenerator = "MangledShuffled",
		PrettyPrint = false,
		Seed = 0,
		Steps = {
			{ Name = "SplitStrings", Settings = {} },
			{ Name = "NumbersToExpressions", Settings = { NumberRepresentationMutation = true } },
			{ Name = "AzureVM", Settings = { LuraphVersion = 14, DecoyDensity = 1.0 } },
		},
	},

	-- =====================================================================
	-- Strong: Full IR transforms + AzureVM mode 15 + Anti-Tamper.
	-- =====================================================================
	["Strong"] = {
		LuaVersion = "Lua51",
		VarNamePrefix = "",
		NameGenerator = "MangledShuffled",
		PrettyPrint = false,
		Seed = 0,
		Steps = {
			{ Name = "MixedBooleanArithmetic", Settings = { Threshold = 0.6, MaxTransforms = 24 } },
			{ Name = "OpaquePredicates", Settings = { Threshold = 0.4, MaxPerBlock = 2 } },
			{ Name = "SplitStrings", Settings = {} },
			{ Name = "NumbersToExpressions", Settings = { NumberRepresentationMutation = true } },
			{ Name = "AzureVM", Settings = {
				LuraphVersion = 15,
				DecoyDensity = 1.4,
				RuntimeChecks = true,
				KeyedSPN = true,
				MacroFusion = true,
			} },
		},
	},

	-- =====================================================================
	-- AzureCore: AzureVM baseline template mode 14 (default)
	-- =====================================================================
	["AzureCore"] = {
		LuaVersion = "Lua51",
		VarNamePrefix = "",
		NameGenerator = "MangledShuffled",
		PrettyPrint = false,
		Seed = 0,
		Steps = {
			{ Name = "AzureVM", Settings = { LuraphVersion = 14 } },
		},
	},

	-- =====================================================================
	-- Azure14: AzureVM template mode 14 with IR pre-transforms
	-- =====================================================================
	["Azure14"] = {
		LuaVersion = "Lua51",
		VarNamePrefix = "",
		NameGenerator = "MangledShuffled",
		PrettyPrint = false,
		Seed = 0,
		Steps = {
			{ Name = "SplitStrings", Settings = {} },
			{ Name = "NumbersToExpressions", Settings = { NumberRepresentationMutation = true } },
			{ Name = "AzureVM", Settings = { LuraphVersion = 14, DecoyDensity = 1.0 } },
		},
	},

	-- =====================================================================
	-- Azure15: AzureVM template mode 15 with IR pre-transforms
	-- =====================================================================
	["Azure15"] = {
		LuaVersion = "Lua51",
		VarNamePrefix = "",
		NameGenerator = "MangledShuffled",
		PrettyPrint = false,
		Seed = 0,
		Steps = {
			{ Name = "SplitStrings", Settings = {} },
			{ Name = "NumbersToExpressions", Settings = { NumberRepresentationMutation = true } },
			{ Name = "AzureVM", Settings = { LuraphVersion = 15, DecoyDensity = 1.2 } },
		},
	},

	-- =====================================================================
	-- AzureGod: IR pre-transforms + 1.5x decoy density + template mode 14
	-- =====================================================================
	["AzureGod"] = {
		LuaVersion = "Lua51",
		VarNamePrefix = "",
		NameGenerator = "MangledShuffled",
		PrettyPrint = false,
		Seed = 0,
		Steps = {
			{ Name = "SplitStrings", Settings = {} },
			{ Name = "NumbersToExpressions", Settings = { NumberRepresentationMutation = true } },
			{ Name = "AzureVM", Settings = { LuraphVersion = 14, DecoyDensity = 1.5 } },
		},
	},

	-- =====================================================================
	-- AzureGod15: IR pre-transforms + 1.5x decoy density + template mode 15
	-- =====================================================================
	["AzureGod15"] = {
		LuaVersion = "Lua51",
		VarNamePrefix = "",
		NameGenerator = "MangledShuffled",
		PrettyPrint = false,
		Seed = 0,
		Steps = {
			{ Name = "SplitStrings", Settings = {} },
			{ Name = "NumbersToExpressions", Settings = { NumberRepresentationMutation = true } },
			{ Name = "AzureVM", Settings = { LuraphVersion = 15, DecoyDensity = 1.5 } },
		},
	},

	-- =====================================================================
	-- AzureGodUltra: Deep CFF, MBA, Opaque Predicates, Keyed SPN, Macro Fusion,
	-- Roblox Anti-Tamper with Silent Poisoning, and SafeRetryWrapper.
	-- =====================================================================
	["AzureGodUltra"] = {
		LuaVersion = "LuaU",
		VarNamePrefix = "",
		NameGenerator = "MangledShuffled",
		PrettyPrint = false,
		Seed = 0,
		Steps = {
			{ Name = "MixedBooleanArithmetic", Settings = { Threshold = 0.7, MaxTransforms = 32 } },
			{ Name = "OpaquePredicates", Settings = { Threshold = 0.5, MaxPerBlock = 2 } },
			{ Name = "DeepControlFlowFlattening", Settings = { Threshold = 1.0, MinStatements = 3, ShuffleStates = true, OpaqueDispatch = true, MaxStates = 128 } },
			{ Name = "SplitStrings", Settings = {} },
			{ Name = "NumbersToExpressions", Settings = { NumberRepresentationMutation = true } },
			{ Name = "AzureVM", Settings = {
				LuraphVersion = 15,
				DecoyDensity = 1.8,
				RuntimeChecks = true,
				InitializationRetries = 2,
				MacroFusion = true,
				KeyedSPN = true,
				TailCallChain = true,
				RobloxAntiTamper = true,
				SilentPoisoning = true,
				NumVariants = 2,
			} },
			{ Name = "SafeRetryWrapper", Settings = { RetryCount = 3 } },
		},
	},

	-- =====================================================================
	-- Fast: Maximum execution speed, zero IR bloat, minimal VM overhead.
	-- =====================================================================
	["Fast"] = {
		LuaVersion = "Lua51",
		VarNamePrefix = "",
		NameGenerator = "MangledShuffled",
		PrettyPrint = false,
		Seed = 0,
		Steps = {
			{ Name = "AzureVM", Settings = { LuraphVersion = 14, DecoyDensity = 0.2 } },
		},
	},

	-- =====================================================================
	-- Balanced: Optimal balance of protection, size, and runtime speed.
	-- =====================================================================
	["Balanced"] = {
		LuaVersion = "Lua51",
		VarNamePrefix = "",
		NameGenerator = "MangledShuffled",
		PrettyPrint = false,
		Seed = 0,
		Steps = {
			{ Name = "SplitStrings", Settings = {} },
			{ Name = "NumbersToExpressions", Settings = { NumberRepresentationMutation = true } },
			{ Name = "AzureVM", Settings = { LuraphVersion = 14, DecoyDensity = 1.0 } },
		},
	},

	-- =====================================================================
	-- Hardened: Multi-layer protection (Deep-CFF + MBA + VM15 + Retry).
	-- =====================================================================
	["Hardened"] = {
		LuaVersion = "Lua51",
		VarNamePrefix = "",
		NameGenerator = "MangledShuffled",
		PrettyPrint = false,
		Seed = 0,
		Steps = {
			{ Name = "MixedBooleanArithmetic", Settings = { Threshold = 0.7, MaxTransforms = 32 } },
			{ Name = "OpaquePredicates", Settings = { Threshold = 0.5, MaxPerBlock = 2 } },
			{ Name = "DeepControlFlowFlattening", Settings = { Threshold = 1.0, MinStatements = 3, ShuffleStates = true, OpaqueDispatch = true, MaxStates = 128 } },
			{ Name = "SplitStrings", Settings = {} },
			{ Name = "NumbersToExpressions", Settings = { NumberRepresentationMutation = true } },
			{ Name = "AzureVM", Settings = {
				LuraphVersion = 15,
				DecoyDensity = 1.5,
				RuntimeChecks = true,
				InitializationRetries = 2,
				MacroFusion = true,
				KeyedSPN = true,
			} },
			{ Name = "SafeRetryWrapper", Settings = { RetryCount = 3 } },
		},
	},

	-- =====================================================================
	-- Research: Deterministic seed profile for analysis and benchmarking.
	-- =====================================================================
	["Research"] = {
		LuaVersion = "Lua51",
		VarNamePrefix = "",
		NameGenerator = "MangledShuffled",
		PrettyPrint = false,
		Seed = 12345,
		Steps = {
			{ Name = "MixedBooleanArithmetic", Settings = { Threshold = 0.5, MaxTransforms = 16 } },
			{ Name = "OpaquePredicates", Settings = { Threshold = 0.3, MaxPerBlock = 1 } },
			{ Name = "SplitStrings", Settings = {} },
			{ Name = "NumbersToExpressions", Settings = { NumberRepresentationMutation = true } },
			{ Name = "AzureVM", Settings = { LuraphVersion = 15, DecoyDensity = 1.0, RuntimeChecks = true, InitializationRetries = 1 } },
		},
	},

	-- =====================================================================
	-- AzureUltra: Pure VM Architecture (zero IR pre-transform passes).
	-- =====================================================================
	["AzureUltra"] = {
		LuaVersion = "LuaU",
		VarNamePrefix = "",
		NameGenerator = "MangledShuffled",
		PrettyPrint = false,
		Seed = 0,
		Steps = {
			{ Name = "AzureVM", Settings = {
				LuraphVersion = 15,
				DecoyDensity = 1.8,
				RuntimeChecks = true,
				InitializationRetries = 2,
				MacroFusion = true,
				KeyedSPN = true,
				TailCallChain = true,
				RobloxAntiTamper = true,
				SilentPoisoning = true,
				NumVariants = 2,
			} },
			{ Name = "SafeRetryWrapper", Settings = { RetryCount = 3 } },
		},
	},

	-- =====================================================================
	-- Azure15_2: Full IR passes + Macro Fusion + Keyed SPN + Anti-Tamper.
	-- =====================================================================
	["Azure15_2"] = {
		LuaVersion = "Lua51",
		VarNamePrefix = "",
		NameGenerator = "MangledShuffled",
		PrettyPrint = false,
		Seed = 0,
		Steps = {
			{ Name = "MixedBooleanArithmetic", Settings = { Threshold = 0.6, MaxTransforms = 24 } },
			{ Name = "OpaquePredicates", Settings = { Threshold = 0.4, MaxPerBlock = 2 } },
			{ Name = "DeepControlFlowFlattening", Settings = { Threshold = 1.0, MinStatements = 3, ShuffleStates = true, OpaqueDispatch = true, MaxStates = 128 } },
			{ Name = "SplitStrings", Settings = {} },
			{ Name = "NumbersToExpressions", Settings = { NumberRepresentationMutation = true } },
			{ Name = "AzureVM", Settings = {
				LuraphVersion = 15,
				DecoyDensity = 1.5,
				RuntimeChecks = true,
				InitializationRetries = 2,
				MacroFusion = true,
				KeyedSPN = true,
				RobloxAntiTamper = true,
				SilentPoisoning = true,
				NumVariants = 2,
			} },
		},
	},
	-- =====================================================================
	-- HydroMax (v5.0): Per-Function Numeric State-Machine + Method-Factory
	-- Zero bytecode stream, zero Base85 blob, zero central constant pool.
	-- =====================================================================
	["HydroMax"] = {
		LuaVersion = "LuaU",
		VarNamePrefix = "",
		NameGenerator = "MangledShuffled",
		PrettyPrint = false,
		Seed = 0,
		Steps = {
			{ Name = "MixedBooleanArithmetic", Settings = { Threshold = 0.7, MaxTransforms = 32 } },
			{ Name = "OpaquePredicates", Settings = { Threshold = 0.5, MaxPerBlock = 2 } },
			{ Name = "DeepControlFlowFlattening", Settings = { Threshold = 1.0, MinStatements = 2, ShuffleStates = true, OpaqueDispatch = true, MaxStates = 128 } },
			{ Name = "SplitStrings", Settings = { MinLength = 3 } },
			{ Name = "NumbersToExpressions", Settings = { NumberRepresentationMutation = true } },
			{ Name = "AzureVM", Settings = {
				Mode = "StateMachine",
				LuraphVersion = 15,
				DecoyDensity = 1.5,
				RuntimeChecks = true,
				InitializationRetries = 2,
				MacroFusion = true,
				RobloxAntiTamper = true,
				SilentPoisoning = true,
				HardcodeGlobals = true,
			} },
			{ Name = "SafeRetryWrapper", Settings = { RetryCount = 3 } },
		},
	},
}

-- Standard and compatibility aliases
presets["HydroV5"] = presets["HydroMax"]
presets["StateMachine"] = presets["HydroMax"]
presets["v5"] = presets["HydroMax"]
presets["PureVM"] = presets["AzureUltra"]
presets["pure"] = presets["AzureUltra"]
presets["Clean"] = presets["Minify"]
presets["Lite"] = presets["Minify"]
presets["Basic"] = presets["Weak"]
presets["Life"] = presets["Weak"]
presets["Standard"] = presets["Medium"]
presets["Solid"] = presets["Strong"]
presets["Shield"] = presets["Strong"]
presets["Classic"] = presets["AzureCore"]
presets["Default"] = presets["AzureCore"]
presets["Stealth"] = presets["Azure14"]
presets["v15"] = presets["Azure15"]
presets["v15.2"] = presets["Azure15_2"]
presets["v15_2"] = presets["Azure15_2"]
presets["Hardcore"] = presets["AzureGod15"]
presets["Armor"] = presets["AzureGod15"]
presets["AzureGod15_2"] = presets["AzureGodUltra"]
presets["Immortal"] = presets["AzureGodUltra"]
presets["HardcoreUltra"] = presets["AzureGodUltra"]

-- MONO 22 Album 3 Chapters Aliases:
presets["Khoidieu"] = presets["AzureGod"]
presets["khoidieu"] = presets["AzureGod"]
presets["Biendieu"] = presets["AzureGod15"]
presets["biendieu"] = presets["AzureGod15"]
presets["Dudieu"] = presets["AzureGodUltra"]
presets["dudieu"] = presets["AzureGodUltra"]

return presets
