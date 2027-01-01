using System;
using System.Runtime.InteropServices;

/// <summary>
/// Minimal Windows TBS (tbs.dll) + raw TPM 2.0 command helpers for NV storage.
/// Only what is needed by the SSH vault: NV_DefineSpace / NV_Write / NV_Read / NV_UndefineSpace.
/// </summary>
public static class TpmTbs
{
    public const uint TBS_SUCCESS = 0;
    public const uint TBS_CONTEXT_VERSION_TWO = 2;
    public const uint TBS_CONTEXT_FLAGS_RAW = 0x1;
    public const uint TBS_CONTEXT_FLAGS_TPM20 = 0x4;

    public const uint TPM_RS_PW = 0x40000009;
    public const uint TPM_RH_OWNER = 0x40000001;
    public const uint TPM_ALG_SHA256 = 0x000B;

    public const uint TPM_CC_NV_ReadPublic = 0x00000169;
    public const uint TPM_CC_NV_DefineSpace = 0x0000012A;
    public const uint TPM_CC_NV_UndefineSpace = 0x00000122;
    public const uint TPM_CC_NV_Write = 0x00000137;
    public const uint TPM_CC_NV_Read = 0x0000014E;

    // TPMA_NV bit values (TPM 2.0): AUTHWRITE | AUTHREAD | NO_DA
    public const uint NV_ATTR_AUTHWRITE = 0x00000004;
    public const uint NV_ATTR_AUTHREAD = 0x00040000;
    public const uint NV_ATTR_NO_DA = 0x02000000;

    [DllImport("tbs.dll", SetLastError = true)]
    private static extern uint Tbsi_Context_Create(byte[] pContextParams, out IntPtr phContext);

    [DllImport("tbs.dll", SetLastError = true)]
    private static extern uint Tbsi_Context_Create(IntPtr pContextParams, out IntPtr phContext);

    [DllImport("tbs.dll", SetLastError = true)]
    private static extern uint Tbsi_Get_OwnerAuth(IntPtr hContext, uint ownerauthType,
        [Out] byte[] pOutputBuf, ref uint pOutputBufLen);

    [DllImport("tbs.dll", SetLastError = true)]
    private static extern uint Tbsip_Submit_Command(IntPtr hContext, uint Locality, uint Priority,
        byte[] pabCommand, uint cbCommand, [Out] byte[] pabResult, ref uint pcbResult);

    [DllImport("tbs.dll", SetLastError = true)]
    private static extern uint Tbsip_Context_Close(IntPtr hContext);

    // ------------------------------------------------------------------ TBS

    /// <summary>Opens a TBS context exposing TPM 2.0.</summary>
    public static IntPtr OpenContext(out uint tbsResult)
    {
        // TBS_CONTEXT_PARAMS2 is native (little-endian) layout, unlike TPM wire format.
        byte[] p = new byte[8];
        p[0] = (byte)TBS_CONTEXT_VERSION_TWO;
        p[4] = (byte)TBS_CONTEXT_FLAGS_TPM20;
        IntPtr h;
        tbsResult = Tbsi_Context_Create(p, out h);
        if (tbsResult != TBS_SUCCESS) h = IntPtr.Zero;
        return h;
    }

    public static void CloseContext(IntPtr h)
    {
        if (h != IntPtr.Zero) { Tbsip_Context_Close(h); }
    }

    /// <summary>Returns owner auth if Windows has it locally; null when unavailable.</summary>
    public static byte[] TryGetOwnerAuth(IntPtr h, uint type, out uint result)
    {
        byte[] buf = new byte[256];
        uint len = (uint)buf.Length;
        result = Tbsi_Get_OwnerAuth(h, type, buf, ref len);
        if (result != TBS_SUCCESS) return null;
        byte[] outp = new byte[len];
        Array.Copy(buf, outp, (int)len);
        return outp;
    }

    /// <summary>Submits a raw TPM command through TBS.</summary>
    public static byte[] Submit(IntPtr h, byte[] command, out uint tbsResult)
    {
        byte[] outp = new byte[4096];
        uint outLen = (uint)outp.Length;
        tbsResult = Tbsip_Submit_Command(h, 0 /* locality */, 100 /* normal */,
            command, (uint)command.Length, outp, ref outLen);
        if (tbsResult != TBS_SUCCESS) return null;
        byte[] mapped = new byte[outLen];
        Array.Copy(outp, mapped, (int)outLen);
        return mapped;
    }

    // --------------------------------------------------------- byte utilities

    private static void WriteU16(byte[] b, int off, int v)
    {
        b[off] = (byte)(v >> 8); b[off + 1] = (byte)v;
    }

    private static void WriteU32(byte[] b, int off, uint v)
    {
        b[off] = (byte)(v >> 24); b[off + 1] = (byte)(v >> 16);
        b[off + 2] = (byte)(v >> 8); b[off + 3] = (byte)v;
    }

    public static int ReadU16(byte[] b, int off)
    {
        return (b[off] << 8) | b[off + 1];
    }

    public static uint ReadU32(byte[] b, int off)
    {
        return ((uint)b[off] << 24) | ((uint)b[off + 1] << 16) |
               ((uint)b[off + 2] << 8) | b[off + 3];
    }

    private static byte[] U16(int v) { byte[] b = new byte[2]; WriteU16(b, 0, v); return b; }
    private static byte[] U32(uint v) { byte[] b = new byte[4]; WriteU32(b, 0, v); return b; }

    private static byte[] Cat(params byte[][] parts)
    {
        int total = 0;
        foreach (byte[] p in parts) total += p.Length;
        byte[] r = new byte[total];
        int o = 0;
        foreach (byte[] p in parts) { Array.Copy(p, 0, r, o, p.Length); o += p.Length; }
        return r;
    }

    private static byte[] Tpm2b(byte[] data)
    {
        return Cat(U16(data.Length), data);
    }

    // ------------------------------------------------------------- TPM commands

    /// <summary>TPMS_AUTH_COMMAND for a password (TPM_RS_PW) session.</summary>
    private static byte[] PasswordSession(byte[] auth)
    {
        if (auth == null) auth = new byte[0];
        byte[] body = Cat(U32(TPM_RS_PW), U16(0), new byte[] { 0 }, U16(auth.Length), auth);
        return Cat(U32((uint)body.Length), body);
    }

    private static byte[] Command(uint code, params byte[][] parts)
    {
        byte[] body = Cat(parts);
        byte[] cmd = new byte[10 + body.Length];
        WriteU16(cmd, 0, 0x8002); // TPM_ST_SESSIONS
        WriteU32(cmd, 2, (uint)cmd.Length);
        WriteU32(cmd, 6, code);
        Array.Copy(body, 0, cmd, 10, body.Length);
        return cmd;
    }

    public static byte[] BuildNvReadPublic(uint nvIndex)
    {
        byte[] cmd = new byte[14];
        WriteU16(cmd, 0, 0x8001); // TPM_ST_NO_SESSIONS
        WriteU32(cmd, 2, 14);
        WriteU32(cmd, 6, TPM_CC_NV_ReadPublic);
        WriteU32(cmd, 10, nvIndex);
        return cmd;
    }

    public static byte[] BuildNvDefineSpace(byte[] ownerAuth, uint nvIndex, byte[] indexAuth,
        uint attributes, int dataSize)
    {
        if (ownerAuth == null) ownerAuth = new byte[0];
        if (indexAuth == null) indexAuth = new byte[0];
        byte[] publicInfo = Cat(
            U32(nvIndex),
            U16((int)TPM_ALG_SHA256),
            U32(attributes),
            U16(0),          // authPolicy size
            U16(dataSize));
        return Command(TPM_CC_NV_DefineSpace,
            U32(TPM_RH_OWNER),
            PasswordSession(ownerAuth),
            Tpm2b(indexAuth),
            Tpm2b(publicInfo));
    }

    public static byte[] BuildNvUndefineSpace(byte[] ownerAuth, uint nvIndex)
    {
        if (ownerAuth == null) ownerAuth = new byte[0];
        return Command(TPM_CC_NV_UndefineSpace,
            U32(TPM_RH_OWNER),
            U32(nvIndex),
            PasswordSession(ownerAuth));
    }

    public static byte[] BuildNvWrite(uint nvIndex, byte[] indexAuth, byte[] data, int offset)
    {
        if (indexAuth == null) indexAuth = new byte[0];
        return Command(TPM_CC_NV_Write,
            U32(nvIndex),
            U32(nvIndex),
            PasswordSession(indexAuth),
            Tpm2b(data),
            U16(offset));
    }

    public static byte[] BuildNvRead(uint nvIndex, byte[] indexAuth, int size, int offset)
    {
        if (indexAuth == null) indexAuth = new byte[0];
        return Command(TPM_CC_NV_Read,
            U32(nvIndex),
            U32(nvIndex),
            PasswordSession(indexAuth),
            U16(size),
            U16(offset));
    }

    // ------------------------------------------------------------ response parse

    public static uint ResponseCode(byte[] response)
    {
        if (response == null || response.Length < 10) return 0xFFFFFFFF;
        return ReadU32(response, 6);
    }

    public static string RcText(uint rc)
    {
        if (rc == 0) return "TPM_RC_SUCCESS";
        uint baseRc = rc & 0x7F;
        uint fmt = (rc >> 7) & 0x1;
        uint param = (rc >> 8) & 0xF;
        string name;
        // TPM_RC format-1 base codes (low 7 bits).
        switch (baseRc)
        {
            case 0x01: name = "TPM_RC_ASYMMETRIC"; break;
            case 0x02: name = "TPM_RC_ATTRIBUTES"; break;
            case 0x03: name = "TPM_RC_HASH"; break;
            case 0x04: name = "TPM_RC_VALUE"; break;
            case 0x05: name = "TPM_RC_HIERARCHY"; break;
            case 0x07: name = "TPM_RC_KEY_SIZE"; break;
            case 0x08: name = "TPM_RC_MGF"; break;
            case 0x09: name = "TPM_RC_MODE"; break;
            case 0x0A: name = "TPM_RC_TYPE"; break;
            case 0x0B: name = "TPM_RC_HANDLE"; break;
            case 0x0C: name = "TPM_RC_KDF"; break;
            case 0x0D: name = "TPM_RC_RANGE"; break;
            case 0x0E: name = "TPM_RC_AUTH_FAIL"; break;
            case 0x0F: name = "TPM_RC_NONCE"; break;
            case 0x10: name = "TPM_RC_PP"; break;
            case 0x12: name = "TPM_RC_SCHEME"; break;
            case 0x15: name = "TPM_RC_SIZE"; break;
            case 0x16: name = "TPM_RC_POLICY_FAIL"; break;
            case 0x1B: name = "TPM_RC_SIGNATURE"; break;
            case 0x1C: name = "TPM_RC_SYMMETRIC"; break;
            case 0x1D: name = "TPM_RC_TAG"; break;
            case 0x1E: name = "TPM_RC_SELECTOR"; break;
            case 0x1F: name = "TPM_RC_INSUFFICIENT"; break;
            case 0x21: name = "TPM_RC_NV_LOCKED"; break;
            case 0x22: name = "TPM_RC_BAD_AUTH"; break;
            case 0x23: name = "TPM_RC_EXPIRED"; break;
            case 0x24: name = "TPM_RC_POLICY_CC"; break;
            case 0x25: name = "TPM_RC_BINDING"; break;
            case 0x26: name = "TPM_RC_CURVE"; break;
            case 0x27: name = "TPM_RC_ECC_POINT"; break;
            default: name = "TPM_RC_" + baseRc.ToString("X2"); break;
        }
        return string.Format("{0} (0x{1:X8}, fmt={2}, param={3})", name, rc, fmt, param);
    }

    public static byte[] ParseNvReadData(byte[] response)
    {
        if (response == null || response.Length < 12) return null;
        uint rc = ResponseCode(response);
        if (rc != 0) return null;
        int off = 10;
        ushort tag = (ushort)((response[0] << 8) | response[1]);
        if (tag == 0x8002) off = 14; // sessions response has parameterSize
        if (response.Length < off + 2) return null;
        int size = ReadU16(response, off);
        if (response.Length < off + 2 + size) return null;
        byte[] data = new byte[size];
        Array.Copy(response, off + 2, data, 0, size);
        return data;
    }

    /// <summary>Formats a successful TPM2_NV_ReadPublic response.</summary>
    public static string DescribeNvPublic(byte[] response)
    {
        if (response == null || response.Length < 16) return null;
        if (ResponseCode(response) != 0) return null;
        int off = 10;
        int size = ReadU16(response, off);
        off += 2;
        if (response.Length < off + size || size < 14) return null;
        int p = off;
        uint nvIndex = ReadU32(response, p); p += 4;
        int nameAlg = ReadU16(response, p); p += 2;
        uint attrs = ReadU32(response, p); p += 4;
        int policySize = ReadU16(response, p); p += 2;
        if (response.Length < p + policySize + 2) return null;
        p += policySize;
        int dataSize = ReadU16(response, p);
        return string.Format(
            "nvIndex=0x{0:X8}, nameAlg=0x{1:X4}, attributes=0x{2:X8} [{3}], authPolicy={4} bytes, dataSize={5}",
            nvIndex, nameAlg, attrs, AttrText(attrs), policySize, dataSize);
    }

    private static string AttrText(uint attrs)
    {
        string[] names = new string[] {
            "PPWRITE", "OWNERWRITE", "AUTHWRITE", "POLICYWRITE",
            null, null, null, null, null, null,
            "POLICY_DELETE", "WRITELOCKED", "WRITEALL", "WRITEDEFINE",
            "WRITE_STCLEAR", "GLOBALLOCK", "PPREAD", "OWNERREAD",
            "AUTHREAD", "POLICYREAD", null, null, null, null, null,
            "NO_DA", "ORDERLY", "CLEAR_STCLEAR", "READLOCKED",
            "WRITTEN", "PLATFORMCREATE", "READ_STCLEAR"
        };
        System.Collections.Generic.List<string> set = new System.Collections.Generic.List<string>();
        for (int i = 0; i < names.Length; i++)
        {
            if (names[i] != null && ((attrs >> i) & 1) != 0) set.Add(names[i]);
        }
        return set.Count == 0 ? "none" : string.Join("|", set.ToArray());
    }
}
