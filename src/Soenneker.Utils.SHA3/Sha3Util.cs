using Microsoft.Extensions.Logging;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Soenneker.Extensions.Arrays.Bytes;
using Soenneker.Extensions.ValueTask;
using Soenneker.Utils.Directory.Abstract;
using Soenneker.Utils.SHA3.Abstract;
using Soenneker.Utils.SHA3.Utils;
using Soenneker.Utils.SHA3.Utils.Abstract;
using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Soenneker.Utils.SHA3;

/// <inheritdoc cref="ISha3Util" />
public sealed class Sha3Util : ISha3Util
{
    private readonly ILogger<Sha3Util> _logger;
    private readonly IDirectoryUtil _directoryUtil;

    // Bigger read buffer tends to reduce syscalls for large files
    private const int _fileReadBufferSize = 128 * 1024;

    private static readonly FileStreamOptions _readOptions = new()
    {
        Access = FileAccess.Read,
        Mode = FileMode.Open,
        Share = FileShare.Read,
        Options = FileOptions.Asynchronous | FileOptions.SequentialScan,
        BufferSize = 1
    };

    public Sha3Util(ILogger<Sha3Util> logger, IDirectoryUtil directoryUtil)
    {
        _logger = logger;
        _directoryUtil = directoryUtil;
    }

    public string HashString(string input, bool log = true)
    {
        if (!SHA3_256.IsSupported)
            return ComputeHashBouncyBytes(input, new Sha3Digest(256), log).ToHex();

        if (log && _logger.IsEnabled(LogLevel.Debug))
            _logger.LogDebug("SHA3 hardware hashing is supported, so using System.Security.Cryptography...");

        ArgumentNullException.ThrowIfNull(input);
        int capacity = input.Length <= 341 ? input.Length * 3 : Encoding.UTF8.GetByteCount(input);
        byte[]? rented = null;
        Span<byte> utf8 = capacity <= 1024 ? stackalloc byte[capacity] : (rented = ArrayPool<byte>.Shared.Rent(capacity)).AsSpan(0, capacity);
        try
        {
            int written = Encoding.UTF8.GetBytes(input, utf8);
            Span<byte> hash = stackalloc byte[SHA3_256.HashSizeInBytes];
            SHA3_256.HashData(utf8[..written], hash);
            return Convert.ToHexString(hash);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(utf8);
            if (rented is not null)
                ArrayPool<byte>.Shared.Return(rented);
        }
    }

    public async ValueTask<string> HashFile(string filePath, bool log = true, CancellationToken cancellationToken = default)
    {
        if (log && _logger.IsEnabled(LogLevel.Debug))
            _logger.LogDebug(SHA3_256.IsSupported
                ? "SHA3 hardware hashing is supported, using that..."
                : "SHA3 hardware hashing is NOT supported, using BouncyCastle...");

        var hash = new byte[SHA3_256.HashSizeInBytes];
        await HashFileBytes(filePath, hash, SHA3_256.IsSupported ? null : new Sha3Digest(256), cancellationToken).NoSync();
        return hash.ToHex();
    }

    public async ValueTask<string> HashDirectory(string directoryPath, bool log = true, CancellationToken cancellationToken = default)
    {
        bool doLog = log && _logger.IsEnabled(LogLevel.Debug);

        if (doLog)
            _logger.LogDebug("Hashing all files in directory ({DirectoryPath})...", directoryPath);

        // Keep stable ordering for deterministic directory hashes
        List<string> filePaths = await _directoryUtil.GetFilesByExtension(directoryPath, "", true, cancellationToken);
        filePaths.Sort(StringComparer.Ordinal);

        if (doLog)
            _logger.LogDebug("Found {FileCount} files to hash in directory ({DirectoryPath})", filePaths.Count, directoryPath);

        using IHashAggregator hashAggregator = CreateAggregator();

        // The files are hashed sequentially. DoFinal resets the fallback digest for the next file.
        Sha3Digest? digest = SHA3_256.IsSupported ? null : new Sha3Digest(256);
        var fileHash = new byte[SHA3_256.HashSizeInBytes];
        foreach (string filePath in filePaths)
        {
            cancellationToken.ThrowIfCancellationRequested();

            // IMPORTANT: hash bytes directly (no hex string round trip)
            await HashFileBytes(filePath, fileHash, digest, cancellationToken).NoSync();

            string relativePath = System.IO.Path.GetRelativePath(directoryPath, filePath);
            byte[] pathBuffer = ArrayPool<byte>.Shared.Rent(sizeof(int) + Encoding.UTF8.GetMaxByteCount(relativePath.Length));

            try
            {
                int written = Encoding.UTF8.GetBytes(relativePath, 0, relativePath.Length, pathBuffer, sizeof(int));
                Span<byte> path = pathBuffer.AsSpan(sizeof(int), written);
                if (System.IO.Path.DirectorySeparatorChar != '/')
                    path.Replace((byte)System.IO.Path.DirectorySeparatorChar, (byte)'/');

                BinaryPrimitives.WriteInt32LittleEndian(pathBuffer, written);
                hashAggregator.Update(pathBuffer, 0, sizeof(int) + written);
                hashAggregator.Update(fileHash, 0, fileHash.Length);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(pathBuffer);
            }
        }

        return hashAggregator.Finish()
                             .ToHex();
    }

    private static IHashAggregator CreateAggregator()
    {
        if (SHA3_256.IsSupported)
            return new IncrementalHashWrapper(IncrementalHash.CreateHash(HashAlgorithmName.SHA3_256));

        return new DigestWrapper(new Sha3Digest(256));
    }

    private static async ValueTask HashFileBytes(string filePath, byte[] hash, Sha3Digest? digest, CancellationToken cancellationToken)
    {
        await using var stream = new FileStream(filePath, _readOptions);
        if (SHA3_256.IsSupported)
        {
            await SHA3_256.HashDataAsync(stream, hash, cancellationToken).NoSync();
            return;
        }

        byte[] buffer = ArrayPool<byte>.Shared.Rent(_fileReadBufferSize);

        try
        {
            while (true)
            {
                int bytesRead = await stream.ReadAsync(buffer.AsMemory(0, _fileReadBufferSize), cancellationToken)
                                            .NoSync();
                if (bytesRead <= 0)
                    break;

                digest!.BlockUpdate(buffer, 0, bytesRead);
            }

            digest!.DoFinal(hash, 0);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer.AsSpan(0, _fileReadBufferSize));
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private byte[] ComputeHashBouncyBytes(string input, Sha3Digest digest, bool log)
    {
        bool doLog = log && _logger.IsEnabled(LogLevel.Debug);
        if (doLog)
            _logger.LogDebug("SHA3 hardware hashing is NOT supported, using BouncyCastle...");

        int byteCount = Encoding.UTF8.GetByteCount(input);
        byte[] rented = ArrayPool<byte>.Shared.Rent(byteCount);

        try
        {
            int written = Encoding.UTF8.GetBytes(input, 0, input.Length, rented, 0);

            digest.BlockUpdate(rented, 0, written);

            var hash = new byte[digest.GetDigestSize()];
            digest.DoFinal(hash, 0);

            return hash;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rented.AsSpan(0, byteCount));
            ArrayPool<byte>.Shared.Return(rented);
        }
    }
}
