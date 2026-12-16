state("EscapeFromPlaytime-Win64-Shipping") { }

startup
{
    settings.Add("splitOnShiftComplete", true, "Auto-split on Shift completion");
    settings.Add("fallbackSplitOnSummary", false, "Fallback: Split on summary screen");
}

init
{
    const long SHOW_FLAG = 0x3E0;
    const int RF_CLASS_DEFAULT_OBJECT = 0x10;
    const int CAP = 1048576;

    var module = modules.First();
    if (module.ModuleMemorySize == 0) throw new Exception("Module not ready");

    long exe = module.BaseAddress.ToInt64();
    var scanner = new SignatureScanner(game, module.BaseAddress, module.ModuleMemorySize);

    var guoTarget = new SigScanTarget(9, "48 83 EC 20 33 F6 48 8D 05 ?? ?? ?? ?? 48 89 01 45 8B D1 48 89 71 10");
    IntPtr guoRip = scanner.Scan(guoTarget);
    long guo = (guoRip != IntPtr.Zero) ? guoRip.ToInt64() + 4 + game.ReadValue<int>(guoRip) : exe + 0xB3991D0;

    var fnpTarget = new SigScanTarget(8, "48 8B D9 74 17 48 8D 05 ?? ?? ?? ?? 48 8B D1 48 8B C8 48 83 C4 20 5B");
    IntPtr fnpRip = scanner.Scan(fnpTarget);
    long fnp = (fnpRip != IntPtr.Zero) ? fnpRip.ToInt64() + 4 + game.ReadValue<int>(fnpRip) : exe + 0xB2B5680;

    if (guo == 0 || fnp == 0)
        throw new Exception("[EFP] Failed to resolve engine structures.");

    Func<long, long> rl = a => game.ReadValue<long>(new IntPtr(a));
    Func<long, int>  ri = a => game.ReadValue<int>(new IntPtr(a));

    Func<int, string> readName = idx =>
    {
        if (idx <= 0) return "";
        long block = rl(fnp + 0x10 + (long)(idx >> 16) * 8);
        if (block == 0) return "";

        long e = block + (long)(idx & 0xFFFF) * 2;
        int h = game.ReadValue<ushort>(new IntPtr(e));
        if ((h & 1) == 1) return "";

        int len = h >> 6;
        if (len <= 0 || len > 128) return "";

        byte[] b = game.ReadBytes(new IntPtr(e + 2), len);
        if (b == null) return "";
        return System.Text.Encoding.ASCII.GetString(b);
    };

    var nameCls = new System.Collections.Generic.Dictionary<int, int>();

    Func<int, int> classify = idx =>
    {
        if (idx <= 0) return 0;
        long block = rl(fnp + 0x10 + (long)(idx >> 16) * 8);
        if (block == 0) return 0;

        long e = block + (long)(idx & 0xFFFF) * 2;
        int h = game.ReadValue<ushort>(new IntPtr(e));
        if ((h & 1) == 1) return 0;

        int len = h >> 6;
        if (len != 15 && len != 17 && len != 20 && len != 23) return 0;

        byte[] b = game.ReadBytes(new IntPtr(e + 2), len);
        if (b == null) return 0;

        string s = System.Text.Encoding.ASCII.GetString(b);
        if (s == "WBP_PlayerHUD_C") return 1;
        if (s == "WBP_AfterActionReport_C") return 2;
        if (s == "UMG_DungeonLoading_C") return 3;
        if (s == "WBP_LoseGameScreen_C") return 4;
        if (s == "BP_EFPGameState_C") return 5;
        return 0;
    };

    var objList = new System.Collections.Generic.List<long>[6];
    var slotList = new System.Collections.Generic.List<int>[6];
    var nidxList = new System.Collections.Generic.List<int>[6];
    for (int k = 1; k <= 5; k++)
    {
        objList[k] = new System.Collections.Generic.List<long>();
        slotList[k] = new System.Collections.Generic.List<int>();
        nidxList[k] = new System.Collections.Generic.List<int>();
    }

    var prevPtr = new long[CAP];
    var prevSer = new int[CAP];

    bool propsProbed = false;
    int offPhase = -1;
    int offMarks = -1;
    int offGameWon = -1;
    int offGameStateTag = -1;

    Func<long, bool> resolveGameStateOffsets = gsObj =>
    {
        if (propsProbed || gsObj == 0) return false;

        long gsClass = rl(gsObj + 0x10);
        if (gsClass == 0) return false;
        if (readName(ri(gsClass + 0x18)) != "BP_EFPGameState_C") return false;

        int superOff = -1;
        int[] superCands = new int[] { 0x40, 0x38, 0x48, 0x30 };
        for (int i = 0; i < superCands.Length; i++)
        {
            long sup = rl(gsClass + superCands[i]);
            if (sup > 0x10000 && readName(ri(sup + 0x18)) == "EFPGameState")
            {
                superOff = superCands[i];
                break;
            }
        }
        if (superOff < 0) return false;

        int childOff = -1;
        int nextOff = -1;
        int offIntOff = -1;

        int[] childCands = new int[] { superOff + 0x10, superOff + 0x08, superOff + 0x18 };
        int[] nextCands = new int[] { 0x18, 0x20 };
        int[] intCands = new int[] { 0x44, 0x4C, 0x48, 0x40 };

        for (int ci = 0; ci < childCands.Length && offIntOff < 0; ci++)
        {
            long firstField = rl(gsClass + childCands[ci]);
            if (firstField < 0x10000) continue;

            for (int ni = 0; ni < nextCands.Length && offIntOff < 0; ni++)
            {
                int nOff = nextCands[ni];
                int nameOff = nOff + 8;
                long f = firstField;
                int guard = 0;
                while (f > 0x10000 && guard++ < 128)
                {
                    string fname = readName(ri(f + nameOff));
                    if (fname == "GameWon")
                    {
                        for (int ii = 0; ii < intCands.Length; ii++)
                        {
                            int io = intCands[ii];
                            int arrDim = ri(f + io - 0x14);
                            int elemSize = ri(f + io - 0x10);
                            int offsetVal = ri(f + io);
                            if (arrDim == 1 && elemSize == 1 && offsetVal > 0x100 && offsetVal < 0x4000)
                            {
                                childOff = childCands[ci];
                                nextOff = nOff;
                                offIntOff = io;
                                break;
                            }
                        }
                        break;
                    }
                    f = rl(f + nOff);
                }
            }
        }

        if (offIntOff < 0)
        {
            propsProbed = true;
            return false;
        }

        long curStruct = gsClass;
        int depth = 0;
        while (curStruct > 0x10000 && depth++ < 6)
        {
            long f = rl(curStruct + childOff);
            int guard = 0;
            while (f > 0x10000 && guard++ < 256)
            {
                string fname = readName(ri(f + nextOff + 8));
                if (fname == "Phase" && offPhase < 0)
                    offPhase = ri(f + offIntOff);
                else if (fname == "Marks" && offMarks < 0)
                    offMarks = ri(f + offIntOff);
                else if (fname == "GameWon" && offGameWon < 0)
                    offGameWon = ri(f + offIntOff);
                else if (fname == "GameStateTag" && offGameStateTag < 0)
                    offGameStateTag = ri(f + offIntOff);

                f = rl(f + nextOff);
            }
            curStruct = rl(curStruct + superOff);
        }

        propsProbed = true;
        return true;
    };

    var clock = System.Diagnostics.Stopwatch.StartNew();
    long nextValidate = 0;
    long nextScan = 0;
    bool scanning = false;
    int cursor = 0;
    int endIdx = 0;
    int lastTotal = 0;
    long objsPtr = 0;

    Func<int, int, bool> scanRange = (from0, to0) =>
    {
        int pos = from0;
        while (pos < to0)
        {
            int inChunk = pos & 0xFFFF;
            int count = Math.Min(512, Math.Min(to0 - pos, 65536 - inChunk));

            long chunkPtr = rl(objsPtr + (long)(pos >> 16) * 8);
            if (chunkPtr != 0)
            {
                byte[] buf = game.ReadBytes(new IntPtr(chunkPtr + (long)inChunk * 0x18), count * 0x18);
                if (buf != null)
                {
                    for (int j = 0; j < count; j++)
                    {
                        int offset = j * 0x18;
                        long obj = BitConverter.ToInt64(buf, offset);
                        int ser = BitConverter.ToInt32(buf, offset + 0x10);
                        int gi = pos + j;

                        if (gi < CAP)
                        {
                            if (prevPtr[gi] == obj && prevSer[gi] == ser) continue;
                            prevPtr[gi] = obj;
                            prevSer[gi] = ser;
                        }

                        if (obj == 0) continue;

                        long nm = rl(obj + 0x18);
                        if (nm == 0 && gi < CAP) { prevPtr[gi] = 0; prevSer[gi] = 0; continue; }

                        int ci = unchecked((int)(nm & 0xFFFFFFFFL));
                        int num = unchecked((int)(nm >> 32));
                        if (num == 0) continue;

                        int objFlags = ri(obj + 0x08);
                        if ((objFlags & RF_CLASS_DEFAULT_OBJECT) != 0) continue;

                        int cls;
                        if (!nameCls.TryGetValue(ci, out cls))
                        {
                            cls = classify(ci);
                            nameCls[ci] = cls;
                        }

                        if (cls != 0)
                        {
                            var list = objList[cls];
                            if (!list.Contains(obj) && list.Count < 16)
                            {
                                list.Add(obj);
                                slotList[cls].Add(gi);
                                nidxList[cls].Add(ci);
                                if (cls == 5 && !propsProbed)
                                    resolveGameStateOffsets(obj);
                            }
                        }
                    }
                }
            }
            pos += count;
        }
        return true;
    };

    Func<bool> step = () =>
    {
        long now = clock.ElapsedMilliseconds;

        if (now >= nextValidate)
        {
            nextValidate = now + 100;
            long arr = rl(guo + 0x10);
            for (int k = 1; k <= 5; k++)
            {
                var objs = objList[k];
                var slots = slotList[k];
                var nidxs = nidxList[k];
                for (int i = objs.Count - 1; i >= 0; i--)
                {
                    int sl = slots[i];
                    long ch = arr == 0 ? 0 : rl(arr + (long)(sl >> 16) * 8);
                    long item = ch == 0 ? 0 : rl(ch + (long)(sl & 0xFFFF) * 0x18);
                    if (item != objs[i] || ri(objs[i] + 0x18) != nidxs[i])
                    {
                        objs.RemoveAt(i);
                        slots.RemoveAt(i);
                        nidxs.RemoveAt(i);
                        if (sl < CAP) { prevPtr[sl] = 0; prevSer[sl] = 0; }
                    }
                }
            }
        }

        objsPtr = rl(guo + 0x10);
        int nowTotal = ri(guo + 0x24);
        if (nowTotal <= 0 || nowTotal > 20000000 || objsPtr == 0) return true;

        if (lastTotal > 0 && nowTotal > lastTotal)
        {
            int to2 = Math.Min(nowTotal, lastTotal + 4096);
            scanRange(lastTotal, to2);
            lastTotal = to2;
        }
        else if (nowTotal < lastTotal)
        {
            lastTotal = nowTotal;
        }

        if (!scanning)
        {
            if (now < nextScan) return true;
            cursor = 0;
            endIdx = nowTotal;
            scanning = true;
            if (lastTotal == 0) lastTotal = nowTotal;
        }

        while (cursor < endIdx && clock.ElapsedMilliseconds - now < 3)
        {
            int to1 = Math.Min(endIdx, cursor + 512);
            scanRange(cursor, to1);
            cursor = to1;
        }

        if (cursor >= endIdx)
        {
            scanning = false;
            nextScan = now + 100;
        }
        return true;
    };

    vars.Step = step;

    vars.Shown = (Func<int, bool>)(k =>
    {
        var objs = objList[k];
        for (int i = objs.Count - 1; i >= 0; i--)
        {
            if (game.ReadValue<byte>(new IntPtr(objs[i] + SHOW_FLAG)) == 1)
                return true;
        }
        return false;
    });

    vars.ReadGameState = (Func<bool>)(() =>
    {
        var gsObjs = objList[5];
        if (gsObjs.Count == 0 || offPhase < 0)
        {
            vars.gsReady = false;
            vars.gsInit = false;
            return false;
        }

        long gs = gsObjs[gsObjs.Count - 1];
        int p = ri(gs + offPhase);
        int m = (offMarks >= 0) ? ri(gs + offMarks) : 0;
        bool gw = (offGameWon >= 0) && ((game.ReadValue<byte>(new IntPtr(gs + offGameWon)) & 1) != 0);
        string tag = (offGameStateTag >= 0) ? readName(ri(gs + offGameStateTag)) : "";

        if (p < 0 || p > 1000)
        {
            vars.gsReady = false;
            return false;
        }

        vars.gsReady = true;
        if (!vars.gsInit)
        {
            vars.phase = p;
            vars.phasePrev = p;
            vars.marks = m;
            vars.marksPrev = m;
            vars.gameWon = gw;
            vars.gameWonPrev = gw;
            vars.gsTag = tag;
            vars.gsInit = true;
            return true;
        }

        vars.phasePrev = vars.phase;
        vars.marksPrev = vars.marks;
        vars.gameWonPrev = vars.gameWon;

        vars.phase = p;
        vars.marks = m;
        vars.gameWon = gw;
        vars.gsTag = tag;
        return true;
    });

    vars.hud = false;
    vars.hudPrev = false;
    vars.res = false;
    vars.resPrev = false;
    vars.loading = false;
    vars.loseScreen = false;

    vars.gsReady = false;
    vars.gsInit = false;
    vars.phase = 0;
    vars.phasePrev = 0;
    vars.marks = 0;
    vars.marksPrev = 0;
    vars.gameWon = false;
    vars.gameWonPrev = false;
    vars.gsTag = "";
}

update
{
    vars.Step();
    vars.ReadGameState();

    vars.hudPrev = vars.hud;
    vars.resPrev = vars.res;

    vars.hud = vars.Shown(1);
    vars.res = vars.Shown(2);
    vars.loading = vars.Shown(3);
    vars.loseScreen = vars.Shown(4);
}

start
{
    return !vars.hudPrev && vars.hud;
}

split
{
    if (vars.gsReady)
    {
        if (settings["splitOnShiftComplete"] && vars.phase > vars.phasePrev)
        {
            return true;
        }
        return false;
    }

    if (settings["fallbackSplitOnSummary"])
    {
        return !vars.resPrev && vars.res;
    }

    return false;
}

isLoading
{
    return vars.loading || vars.res;
}
