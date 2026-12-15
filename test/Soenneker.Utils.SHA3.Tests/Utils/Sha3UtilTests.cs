using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Soenneker.Tests.Attributes.Local;
using Soenneker.Tests.HostedUnit;
using Soenneker.Utils.SHA3.Abstract;
using Soenneker.Utils.SHA3.Tests;


namespace Soenneker.Utils.Sha3.Tests.Utils;

[ClassDataSource<Host>(Shared = SharedType.PerTestSession)]
public class Sha3UtilTests : HostedUnitTest
{
    private readonly ISha3Util _util;

    public Sha3UtilTests(Host host) : base(host)
    {
        _util = Resolve<ISha3Util>(true);
    }

    [Test]
    public void HashString_should_hash_string()
    {
        string result = _util.HashString(Faker.Random.AlphaNumeric(20));
        result.Should().NotBeNullOrEmpty();
    }

    [Test]
    public void HashString_should_hash_string_consistently()
    {
        string? test = Faker.Random.AlphaNumeric(20);

        string result1 = _util.HashString(test);
        string result2 = _util.HashString(test);

        result1.Should().Be(result2);
    }

    [Test]
    public void HashString_should_match_sha3_256_known_vector()
    {
        string result = _util.HashString("abc", log: false);

        result.Should().Be("3A985DA74FE225B2045C172D6BD390BD855F086E3E9D525B46BFE24511431532");
        result.Should().HaveLength(64);
    }

    [Test]
    public async ValueTask HashFile_should_hash(CancellationToken cancellationToken)
    {
        string result = await _util.HashFile(System.IO.Path.Combine("Resources", "testfile.txt"), true, cancellationToken);
        result.Should().NotBeNullOrEmpty();
    }

    [Test]
    public async ValueTask HashDirectory_frames_normalized_utf8_paths_and_raw_hashes(CancellationToken cancellationToken)
    {
        var directory = System.IO.Directory.CreateTempSubdirectory();
        try
        {
            var child = directory.CreateSubdirectory("nested");
            string path = System.IO.Path.Combine(child.FullName, "caf\u00e9.txt");
            await System.IO.File.WriteAllTextAsync(path, "abc", cancellationToken);
            string hash = await _util.HashDirectory(directory.FullName, false, cancellationToken);
            hash.Should().Be("4D0CD567F9E01B6413ECAAB49BD5AC70766D950F8C52A5BBCBA872F5AD867FE3");
        }
        finally
        {
            directory.Delete(true);
        }
    }

    [LocalOnly]
    [Test]
    [Skip("Manual")]
    public async ValueTask HashDirectory_should_hash()
    {
        string result = await _util.HashDirectory(@"c:\cloudflare", true, System.Threading.CancellationToken.None);
        result.Should().NotBeNullOrEmpty();
    }
}

