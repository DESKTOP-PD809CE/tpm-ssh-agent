using System;
using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;

namespace TpmSshAgent
{
    /// <summary>
    /// Minimal SSH agent backed by a non-exportable ECDSA P-256 key that lives
    /// in the Windows TPM (Microsoft Platform Crypto Provider). The private key
    /// never enters this process; only a CNG key handle is held.
    /// </summary>
    internal static class Program
    {
        private const string ProviderName = "Microsoft Platform Crypto Provider";
        private const string DefaultKeyName = "TPM-SSH-Agent-Key";
        private const string DefaultPipeName = "tpm-ssh-agent";

        private const byte SSH_AGENT_FAILURE = 5;
        private const byte SSH_AGENTC_REQUEST_IDENTITIES = 11;
        private const byte SSH_AGENT_IDENTITIES_ANSWER = 12;
        private const byte SSH_AGENTC_SIGN_REQUEST = 13;
        private const byte SSH_AGENT_SIGN_RESPONSE = 14;

        private static int Main(string[] args)
        {
            if (args.Length == 0)
            {
                PrintUsage();
                return 1;
            }

            string command = args[0].ToLowerInvariant();
            string keyName = GetOption(args, "--key-name", DefaultKeyName);
            string pipeName = GetOption(args, "--pipe-name", DefaultPipeName);
            string comment = GetOption(args, "--comment", "tpm-ssh-agent@" + Environment.MachineName);
            bool force = HasFlag(args, "--force");
            bool verbose = HasFlag(args, "--verbose");

            try
            {
                switch (command)
                {
                    case "create-key":
                        return CmdCreateKey(keyName, comment, force, verbose);
                    case "pubkey":
                        return CmdPubKey(keyName, comment);
                    case "serve":
                        return CmdServe(keyName, pipeName, comment, verbose);
                    case "status":
                        return CmdStatus(pipeName, verbose);
                    case "selftest":
                        return CmdSelfTest(keyName);
                    default:
                        PrintUsage();
                        return 1;
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("ERROR: " + ex.Message);
                if (verbose)
                {
                    Console.Error.WriteLine(ex.ToString());
                }
                return 1;
            }
        }

        private static void PrintUsage()
        {
            Console.WriteLine("tpm-ssh-agent - SSH agent whose private key is held by the TPM");
            Console.WriteLine();
            Console.WriteLine("  tpm-ssh-agent create-key [--force] [--key-name NAME] [--comment TEXT]");
            Console.WriteLine("  tpm-ssh-agent pubkey [--key-name NAME] [--comment TEXT]");
            Console.WriteLine("  tpm-ssh-agent serve [--key-name NAME] [--pipe-name NAME] [--verbose]");
            Console.WriteLine("  tpm-ssh-agent status [--pipe-name NAME]");
            Console.WriteLine("  tpm-ssh-agent selftest [--key-name NAME]");
            Console.WriteLine();
            Console.WriteLine("Defaults: key name '" + DefaultKeyName + "', pipe \\\\.\\pipe\\" + DefaultPipeName);
        }

        private static int CmdCreateKey(string keyName, string comment, bool force, bool verbose)
        {
            CngKey key = null;
            bool existed = true;
            try
            {
                try
                {
                    key = OpenKey(keyName, false);
                }
                catch (CryptographicException)
                {
                    existed = false;
                }

                if (existed && force)
                {
                    key.Delete();
                    key = null;
                    existed = false;
                    Console.Error.WriteLine("Removed existing TPM key '" + keyName + "'.");
                }

                if (existed)
                {
                    ValidateKey(key, keyName);
                    Console.Error.WriteLine("Using existing TPM key '" + keyName + "'.");
                }
                else
                {
                    key = CreateKey(keyName);
                    Console.Error.WriteLine("Created non-exportable TPM ECDSA P-256 key '" + keyName + "'.");
                }

                byte[] blob = BuildPublicKeyBlob(key);
                Console.WriteLine(FormatAuthorizedKey(blob, comment));
                return 0;
            }
            finally
            {
                if (key != null)
                {
                    key.Dispose();
                }
            }
        }

        private static int CmdPubKey(string keyName, string comment)
        {
            using (CngKey key = OpenKey(keyName, false))
            {
                ValidateKey(key, keyName);
                Console.WriteLine(FormatAuthorizedKey(BuildPublicKeyBlob(key), comment));
            }
            return 0;
        }

        private static int CmdSelfTest(string keyName)
        {
            using (CngKey key = OpenKey(keyName, false))
            {
                ValidateKey(key, keyName);
                byte[] data = new byte[32];
                using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
                {
                    rng.GetBytes(data);
                }

                using (ECDsaCng ecdsa = new ECDsaCng(key))
                {
                    byte[] signature = ecdsa.SignData(data, HashAlgorithmName.SHA256);
                    bool ok = ecdsa.VerifyData(data, signature, HashAlgorithmName.SHA256);
                    Console.WriteLine("TPM ECDSA P-256 sign/verify: " + (ok ? "OK" : "FAILED"));
                    Console.WriteLine("signature bytes: " + signature.Length);
                    return ok ? 0 : 1;
                }
            }
        }

        private static int CmdStatus(string pipeName, bool verbose)
        {
            try
            {
                using (NamedPipeClientStream client = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut))
                {
                    client.Connect(750);
                    WriteMessage(client, new byte[] { SSH_AGENTC_REQUEST_IDENTITIES });
                    byte[] response = ReadMessage(client);
                    if (response == null || response.Length < 5 || response[0] != SSH_AGENT_IDENTITIES_ANSWER)
                    {
                        Console.Error.WriteLine("Agent responded with an unexpected message.");
                        return 1;
                    }

                    uint count = ReadUInt32BE(response, 1);
                    Console.WriteLine("TPM SSH agent is running. Identities: " + count);
                    return count > 0 ? 0 : 1;
                }
            }
            catch (Exception ex)
            {
                if (verbose)
                {
                    Console.Error.WriteLine("status: " + ex.Message);
                }
                else
                {
                    Console.Error.WriteLine("TPM SSH agent is not running on pipe \\\\.\\pipe\\" + pipeName);
                }
                return 1;
            }
        }

        private static int CmdServe(string keyName, string pipeName, string comment, bool verbose)
        {
            CngKey key;
            try
            {
                key = OpenKey(keyName, false);
                ValidateKey(key, keyName);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("Cannot open TPM key '" + keyName + "': " + ex.Message);
                Console.Error.WriteLine("Run 'tpm-ssh-agent create-key' first.");
                return 3;
            }

            byte[] publicBlob = BuildPublicKeyBlob(key);
            string mutexName = "Local\\TpmSshAgent_" + pipeName.Replace('\\', '_').Replace('/', '_');
            bool createdNew;
            using (Mutex mutex = new Mutex(true, mutexName, out createdNew))
            {
                if (!createdNew)
                {
                    Console.Error.WriteLine("Another TPM SSH agent is already running for pipe '" + pipeName + "'.");
                    return 2;
                }

                PipeSecurity pipeSecurity = CreatePipeSecurity();
                object signLock = new object();

                Console.WriteLine("TPM SSH agent listening on \\\\.\\pipe\\" + pipeName);
                Console.WriteLine("Key: " + FormatAuthorizedKey(publicBlob, comment));

                while (true)
                {
                    NamedPipeServerStream server = null;
                    try
                    {
                        server = new NamedPipeServerStream(
                            pipeName,
                            PipeDirection.InOut,
                            NamedPipeServerStream.MaxAllowedServerInstances,
                            PipeTransmissionMode.Byte,
                            PipeOptions.None,
                            0,
                            0,
                            pipeSecurity);
                        server.WaitForConnection();

                        NamedPipeServerStream connected = server;
                        Thread worker = new Thread(delegate ()
                        {
                            HandleConnection(connected, key, publicBlob, comment, signLock, verbose);
                        });
                        worker.IsBackground = true;
                        worker.Start();
                    }
                    catch (Exception ex)
                    {
                        if (verbose)
                        {
                            Console.Error.WriteLine("accept: " + ex.Message);
                        }
                        if (server != null)
                        {
                            try { server.Dispose(); } catch { }
                        }
                        Thread.Sleep(100);
                    }
                }
            }
        }

        private static void HandleConnection(
            NamedPipeServerStream server,
            CngKey key,
            byte[] publicBlob,
            string comment,
            object signLock,
            bool verbose)
        {
            try
            {
                using (server)
                {
                    while (true)
                    {
                        byte[] request = ReadMessage(server);
                        if (request == null)
                        {
                            break;
                        }

                        byte[] response = HandleMessage(request, key, publicBlob, comment, signLock);
                        WriteMessage(server, response);
                        if (verbose)
                        {
                            Console.Error.WriteLine("handled message type " + request[0]);
                        }
                    }
                }
            }
            catch (IOException)
            {
            }
            catch (Exception ex)
            {
                if (verbose)
                {
                    Console.Error.WriteLine("connection: " + ex.Message);
                }
            }
        }

        private static byte[] HandleMessage(byte[] request, CngKey key, byte[] publicBlob, string comment, object signLock)
        {
            if (request == null || request.Length == 0)
            {
                return new byte[] { SSH_AGENT_FAILURE };
            }

            byte type = request[0];
            if (type == SSH_AGENTC_REQUEST_IDENTITIES)
            {
                return BuildIdentitiesAnswer(publicBlob, comment);
            }

            if (type == SSH_AGENTC_SIGN_REQUEST)
            {
                int pos = 1;
                byte[] keyBlob;
                byte[] data;
                if (!ReadString(request, ref pos, out keyBlob) ||
                    !ReadString(request, ref pos, out data) ||
                    pos + 4 > request.Length)
                {
                    return new byte[] { SSH_AGENT_FAILURE };
                }

                if (!BytesEqual(keyBlob, publicBlob))
                {
                    return new byte[] { SSH_AGENT_FAILURE };
                }

                try
                {
                    byte[] signatureBlob;
                    lock (signLock)
                    {
                        signatureBlob = SignSsh(key, data);
                    }
                    return BuildSignResponse(signatureBlob);
                }
                catch
                {
                    return new byte[] { SSH_AGENT_FAILURE };
                }
            }

            // Adding, removing, locking keys and extensions are intentionally unsupported.
            return new byte[] { SSH_AGENT_FAILURE };
        }

        private static CngKey OpenKey(string keyName, bool create)
        {
            CngProvider provider = new CngProvider(ProviderName);
            try
            {
                return CngKey.Open(keyName, provider);
            }
            catch (CryptographicException)
            {
                if (!create)
                {
                    throw;
                }
            }

            return CreateKey(keyName);
        }

        private static CngKey CreateKey(string keyName)
        {
            CngKeyCreationParameters parameters = new CngKeyCreationParameters();
            parameters.Provider = new CngProvider(ProviderName);
            parameters.ExportPolicy = CngExportPolicies.None;
            parameters.KeyCreationOptions = CngKeyCreationOptions.None;
            parameters.KeyUsage = CngKeyUsages.Signing;
            return CngKey.Create(CngAlgorithm.ECDsaP256, keyName, parameters);
        }

        private static void ValidateKey(CngKey key, string keyName)
        {
            // CNG reports the persisted key algorithm as "ECDSA" rather than
            // "ECDSA_P256"; the curve size distinguishes P-256 from P-384.
            bool isEcdsa = string.Equals(key.Algorithm.Algorithm, "ECDSA", StringComparison.OrdinalIgnoreCase) ||
                           string.Equals(key.Algorithm.Algorithm, CngAlgorithm.ECDsaP256.Algorithm, StringComparison.OrdinalIgnoreCase);
            if (!isEcdsa || key.KeySize != 256)
            {
                throw new InvalidOperationException("TPM key '" + keyName + "' is not an ECDSA P-256 key.");
            }
            if ((key.KeyUsage & CngKeyUsages.Signing) == 0)
            {
                throw new InvalidOperationException("TPM key '" + keyName + "' cannot be used for signing.");
            }
            if (key.ExportPolicy != CngExportPolicies.None)
            {
                throw new InvalidOperationException("TPM key '" + keyName + "' must be non-exportable.");
            }
        }

        private static byte[] BuildPublicKeyBlob(CngKey key)
        {
            using (ECDsaCng ecdsa = new ECDsaCng(key))
            {
                ECParameters parameters = ecdsa.ExportParameters(false);
                if (parameters.Q.X == null || parameters.Q.Y == null ||
                    parameters.Q.X.Length != 32 || parameters.Q.Y.Length != 32)
                {
                    throw new InvalidOperationException("Unexpected ECDSA public key size.");
                }

                byte[] point = new byte[65];
                point[0] = 0x04;
                Buffer.BlockCopy(parameters.Q.X, 0, point, 1, 32);
                Buffer.BlockCopy(parameters.Q.Y, 0, point, 33, 32);

                return Concat(
                    SshString(Encoding.ASCII.GetBytes("ecdsa-sha2-nistp256")),
                    SshString(Encoding.ASCII.GetBytes("nistp256")),
                    SshString(point));
            }
        }

        private static byte[] SignSsh(CngKey key, byte[] data)
        {
            byte[] raw;
            using (ECDsaCng ecdsa = new ECDsaCng(key))
            {
                raw = ecdsa.SignData(data, HashAlgorithmName.SHA256);
            }

            if (raw.Length != 64)
            {
                throw new InvalidOperationException("Unexpected ECDSA signature length: " + raw.Length);
            }

            byte[] r = new byte[32];
            byte[] s = new byte[32];
            Buffer.BlockCopy(raw, 0, r, 0, 32);
            Buffer.BlockCopy(raw, 32, s, 0, 32);

            byte[] signatureData = Concat(SshString(ToMpint(r)), SshString(ToMpint(s)));
            return Concat(
                SshString(Encoding.ASCII.GetBytes("ecdsa-sha2-nistp256")),
                SshString(signatureData));
        }

        private static byte[] ToMpint(byte[] value)
        {
            int start = 0;
            while (start < value.Length - 1 && value[start] == 0)
            {
                start++;
            }

            int length = value.Length - start;
            bool highBit = (value[start] & 0x80) != 0;
            byte[] result = new byte[length + (highBit ? 1 : 0)];
            if (highBit)
            {
                Buffer.BlockCopy(value, start, result, 1, length);
            }
            else
            {
                Buffer.BlockCopy(value, start, result, 0, length);
            }
            return result;
        }

        private static byte[] BuildIdentitiesAnswer(byte[] publicBlob, string comment)
        {
            using (MemoryStream ms = new MemoryStream())
            {
                ms.WriteByte(SSH_AGENT_IDENTITIES_ANSWER);
                WriteUInt32BE(ms, 1);
                WriteString(ms, publicBlob);
                WriteString(ms, Encoding.UTF8.GetBytes(comment));
                return ms.ToArray();
            }
        }

        private static byte[] BuildSignResponse(byte[] signatureBlob)
        {
            using (MemoryStream ms = new MemoryStream())
            {
                ms.WriteByte(SSH_AGENT_SIGN_RESPONSE);
                WriteUInt32BE(ms, (uint)signatureBlob.Length);
                ms.Write(signatureBlob, 0, signatureBlob.Length);
                return ms.ToArray();
            }
        }

        private static string FormatAuthorizedKey(byte[] publicBlob, string comment)
        {
            return "ecdsa-sha2-nistp256 " + Convert.ToBase64String(publicBlob) + " " + comment;
        }

        private static PipeSecurity CreatePipeSecurity()
        {
            PipeSecurity security = new PipeSecurity();
            SecurityIdentifier currentUser = WindowsIdentity.GetCurrent().User;
            security.AddAccessRule(new PipeAccessRule(currentUser, PipeAccessRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                PipeAccessRights.FullControl,
                AccessControlType.Allow));
            security.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                PipeAccessRights.FullControl,
                AccessControlType.Allow));
            return security;
        }

        private static byte[] ReadMessage(Stream stream)
        {
            byte[] lengthBytes = new byte[4];
            if (!ReadExact(stream, lengthBytes, 4))
            {
                return null;
            }

            uint length = ReadUInt32BE(lengthBytes, 0);
            if (length > 4 * 1024 * 1024)
            {
                throw new InvalidDataException("Agent message is too large.");
            }

            byte[] payload = new byte[length];
            if (!ReadExact(stream, payload, (int)length))
            {
                return null;
            }
            return payload;
        }

        private static void WriteMessage(Stream stream, byte[] payload)
        {
            byte[] lengthBytes = new byte[4];
            WriteUInt32BE(lengthBytes, 0, (uint)payload.Length);
            stream.Write(lengthBytes, 0, 4);
            stream.Write(payload, 0, payload.Length);
            stream.Flush();
        }

        private static bool ReadExact(Stream stream, byte[] buffer, int count)
        {
            int offset = 0;
            while (offset < count)
            {
                int read = stream.Read(buffer, offset, count - offset);
                if (read <= 0)
                {
                    return false;
                }
                offset += read;
            }
            return true;
        }

        private static bool ReadString(byte[] payload, ref int position, out byte[] value)
        {
            value = null;
            if (position + 4 > payload.Length)
            {
                return false;
            }

            uint length = ReadUInt32BE(payload, position);
            position += 4;
            if (length > (uint)(payload.Length - position))
            {
                return false;
            }

            value = new byte[length];
            Buffer.BlockCopy(payload, position, value, 0, (int)length);
            position += (int)length;
            return true;
        }

        private static void WriteString(Stream stream, byte[] value)
        {
            byte[] lengthBytes = new byte[4];
            WriteUInt32BE(lengthBytes, 0, (uint)value.Length);
            stream.Write(lengthBytes, 0, 4);
            stream.Write(value, 0, value.Length);
        }

        private static byte[] SshString(byte[] value)
        {
            byte[] result = new byte[4 + value.Length];
            WriteUInt32BE(result, 0, (uint)value.Length);
            Buffer.BlockCopy(value, 0, result, 4, value.Length);
            return result;
        }

        private static byte[] Concat(params byte[][] parts)
        {
            int length = 0;
            foreach (byte[] part in parts)
            {
                length += part.Length;
            }

            byte[] result = new byte[length];
            int offset = 0;
            foreach (byte[] part in parts)
            {
                Buffer.BlockCopy(part, 0, result, offset, part.Length);
                offset += part.Length;
            }
            return result;
        }

        private static bool BytesEqual(byte[] left, byte[] right)
        {
            if (left.Length != right.Length)
            {
                return false;
            }

            int diff = 0;
            for (int i = 0; i < left.Length; i++)
            {
                diff |= left[i] ^ right[i];
            }
            return diff == 0;
        }

        private static uint ReadUInt32BE(byte[] buffer, int offset)
        {
            return ((uint)buffer[offset] << 24) |
                   ((uint)buffer[offset + 1] << 16) |
                   ((uint)buffer[offset + 2] << 8) |
                   buffer[offset + 3];
        }

        private static void WriteUInt32BE(byte[] buffer, int offset, uint value)
        {
            buffer[offset] = (byte)(value >> 24);
            buffer[offset + 1] = (byte)(value >> 16);
            buffer[offset + 2] = (byte)(value >> 8);
            buffer[offset + 3] = (byte)value;
        }

        private static void WriteUInt32BE(Stream stream, uint value)
        {
            byte[] buffer = new byte[4];
            WriteUInt32BE(buffer, 0, value);
            stream.Write(buffer, 0, 4);
        }

        private static string GetOption(string[] args, string name, string fallback)
        {
            for (int i = 1; i < args.Length; i++)
            {
                if (string.Equals(args[i], name, StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                {
                    return args[i + 1];
                }
            }
            return fallback;
        }

        private static bool HasFlag(string[] args, string name)
        {
            for (int i = 1; i < args.Length; i++)
            {
                if (string.Equals(args[i], name, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }
    }
}
