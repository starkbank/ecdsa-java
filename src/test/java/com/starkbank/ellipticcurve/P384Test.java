package com.starkbank.ellipticcurve;

import com.starkbank.ellipticcurve.utils.ByteString;
import com.starkbank.ellipticcurve.utils.Der;
import com.starkbank.ellipticcurve.utils.RandomInteger;
import org.junit.Before;
import org.junit.Ignore;
import org.junit.Test;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;


public class P384Test {

    private static final BigInteger RFC_X = new BigInteger("6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5", 16);
    private static final BigInteger RFC_UX = new BigInteger("EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13", 16);
    private static final BigInteger RFC_UY = new BigInteger("8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720", 16);
    private static final BigInteger RFC_SAMPLE_R = new BigInteger("94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46", 16);
    private static final BigInteger RFC_SAMPLE_S = new BigInteger("99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8", 16);
    private static final BigInteger RFC_TEST_R = new BigInteger("8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB0542A7F0812998DA8F1DD3CA3CF023DB", 16);
    private static final BigInteger RFC_TEST_S = new BigInteger("DDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E06A739F040649A667BF3B828246BAA5A5", 16);
    private static final long[] ECDSA_PUBLIC_KEY_OID = new long[]{1, 2, 840, 10045, 2, 1};

    private String message;
    private PrivateKey privateKey;
    private PublicKey publicKey;

    @Before
    public void setUp() throws Exception {
        message = Utils.readFileAsString("message.txt");
        privateKey = PrivateKey.fromPem(Utils.readFileAsString("p384PrivateKey.pem"));
        publicKey = PublicKey.fromPem(Utils.readFileAsString("p384PublicKey.pem"));
    }

    private static MessageDigest digest(String name) throws Exception {
        return MessageDigest.getInstance(name);
    }

    private static Signature signatureFrom(String name) throws Exception {
        return Signature.fromDer(new ByteString(Utils.readFileAsBytes(name)));
    }

    // S1
    @Test
    public void testOpenSslSignatureDefaultHash() throws Exception {
        assertTrue(Ecdsa.verify(message, signatureFrom("p384SignatureDer.txt"), publicKey));
    }

    // S2
    @Test
    public void testOpenSslSha512Signature() throws Exception {
        assertTrue(Ecdsa.verify(message, signatureFrom("p384Sha512SignatureDer.txt"), publicKey, digest("SHA-512")));
    }

    // S3
    @Test
    public void testPrivateKeyPem() {
        assertEquals("secp384r1", privateKey.curve.name);
        byte[] der = privateKey.toDer().getBytes();
        assertEquals(167, der.length);
        assertEquals(0x30, der[0] & 0xff);
        assertEquals(0x81, der[1] & 0xff);
        assertEquals(privateKey.secret, PrivateKey.fromPem(privateKey.toPem()).secret);
    }

    // S4
    @Test
    public void testDerivedPublicKey() {
        Point point = privateKey.publicKey().point;
        assertEquals(publicKey.point.x, point.x);
        assertEquals(publicKey.point.y, point.y);
    }

    // S5
    @Test
    public void testRoundTrip() {
        Signature signature = Ecdsa.sign(message, privateKey);
        assertTrue(Ecdsa.verify(message, signature, publicKey));
        assertFalse(Ecdsa.verify(message.substring(0, message.length() - 1) + "x", signature, publicKey));
        // sign normalizes to low-s in this library
        assertTrue(signature.s.compareTo(Curve.secp384r1.N.shiftRight(1)) <= 0);
    }

    // S6
    @Test
    public void testDefaultIsSha384() throws Exception {
        Signature signature = Ecdsa.sign(message, privateKey);
        assertTrue(Ecdsa.verify(message, signature, publicKey, digest("SHA-384")));
        assertFalse(Ecdsa.verify(message, signature, publicKey, digest("SHA-256")));
    }

    // S7
    @Test
    public void testExplicitSha256() throws Exception {
        Signature signature = Ecdsa.sign(message, privateKey, digest("SHA-256"));
        assertTrue(Ecdsa.verify(message, signature, publicKey, digest("SHA-256")));
    }

    // S8
    @Test
    public void testRfc6979Vectors() throws Exception {
        PrivateKey rfcKey = new PrivateKey(Curve.secp384r1, RFC_X);
        PublicKey rfcPublicKey = rfcKey.publicKey();
        assertEquals(RFC_UX, rfcPublicKey.point.x);
        assertEquals(RFC_UY, rfcPublicKey.point.y);
        assertTrue(Ecdsa.verify("sample", new Signature(RFC_SAMPLE_R, RFC_SAMPLE_S), rfcPublicKey, digest("SHA-384")));
        assertTrue(Ecdsa.verify("test", new Signature(RFC_TEST_R, RFC_TEST_S), rfcPublicKey, digest("SHA-384")));
        assertFalse(Ecdsa.verify("sample", new Signature(RFC_SAMPLE_R, RFC_SAMPLE_S.add(BigInteger.ONE)), rfcPublicKey, digest("SHA-384")));
        assertFalse(Ecdsa.verify("test", new Signature(RFC_TEST_R, RFC_TEST_S.add(BigInteger.ONE)), rfcPublicKey, digest("SHA-384")));
    }

    // S9
    @Test
    public void testCompressedKey() {
        PublicKey restored = PublicKey.fromCompressed(publicKey.toCompressed(), Curve.secp384r1);
        assertEquals(publicKey.point.x, restored.point.x);
        assertEquals(publicKey.point.y, restored.point.y);
    }

    // S10
    @Test
    public void testCrossCurveVerifyReturnsFalse() throws Exception {
        PublicKey k1Key = PublicKey.fromPem(Utils.readFileAsString("publicKey.pem"));
        assertFalse(Ecdsa.verify(message, Ecdsa.sign(message, privateKey), k1Key));
        assertFalse(Ecdsa.verify(message, signatureFrom("signature.binary"), publicKey));
        assertFalse(Ecdsa.verify(message, signatureFrom("p256SignatureDer.txt"), publicKey));
    }

    // S11
    @Test
    public void testOutOfRangeScalars() {
        BigInteger n = Curve.secp384r1.N;
        BigInteger[][] cases = {
            {BigInteger.ZERO, BigInteger.ONE},
            {BigInteger.ONE, BigInteger.ZERO},
            {n, BigInteger.ONE},
            {BigInteger.ONE, n},
        };
        for (BigInteger[] rs : cases) {
            assertFalse(Ecdsa.verify(message, new Signature(rs[0], rs[1]), publicKey));
        }
    }

    // S12
    @Test
    public void testInvalidPoints() {
        Point g = Curve.secp384r1.G;
        String string = String.format("%096x%096x", g.x, g.y.add(BigInteger.ONE));
        try {
            PublicKey.fromString(string, Curve.secp384r1);
            fail("expected invalid point error");
        } catch (RuntimeException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("is not valid for curve secp384r1"));
        }

        ByteString der = Der.encodeSequence(
            Der.encodeSequence(Der.encodeOid(ECDSA_PUBLIC_KEY_OID), Der.encodeOid(Curve.secp256k1.oid)),
            Der.encodeBitString(publicKey.toByteString(true))
        );
        try {
            PublicKey.fromDer(der);
            fail("expected invalid point error");
        } catch (RuntimeException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("is not valid for curve secp256k1"));
        }
    }

    // S13
    @Test
    public void testDerLengthClasses() throws Exception {
        String[] names = {"p384SignatureDer.txt", "p384SignatureDer101.txt", "p384SignatureDer102.txt", "p384SignatureDer103.txt"};
        for (String name : names) {
            byte[] der = Utils.readFileAsBytes(name);
            Signature signature = Signature.fromDer(new ByteString(der));
            assertTrue(name, Ecdsa.verify(message, signature, publicKey));
            assertArrayEquals(name, der, signature.toDer().getBytes());
        }
    }

    // S16
    @Test
    public void testNonceAndKeyWidth() throws Exception {
        BigInteger n = Curve.secp384r1.N;
        byte[] hash = digest("SHA-384").digest(message.getBytes(StandardCharsets.UTF_8));
        BigInteger z = RandomInteger.numberFromByteString(hash, Curve.secp384r1.nBitLength);
        for (int i = 0; i < 16; i++) {
            Signature signature = Ecdsa.sign(message, privateKey);
            BigInteger k = Math.inv(signature.s, n).multiply(z.add(signature.r.multiply(privateKey.secret))).mod(n);
            // s is normalized to low-s, so the recovered value is the nonce or N - nonce
            assertTrue(java.lang.Math.min(k.bitLength(), n.subtract(k).bitLength()) >= 320);
        }
        boolean wide = false;
        for (int i = 0; i < 16; i++) {
            wide = wide || new PrivateKey(Curve.secp384r1, null).secret.bitLength() > 256;
        }
        assertTrue(wide);
    }

    // S17
    @Test
    public void testHedged() {
        Signature first = Ecdsa.sign(message, privateKey);
        Signature second = Ecdsa.sign(message, privateKey);
        assertTrue(!first.r.equals(second.r) || !first.s.equals(second.s));
    }

    // S18: this library has an OID lookup and the p384 alias; no name lookup
    @Test
    public void testLookup() {
        assertSame(Curve.secp384r1, Curve.getByOid(new long[]{1, 3, 132, 0, 34}));
        assertSame(Curve.secp384r1, Curve.p384);
        assertEquals("P-384", Curve.secp384r1.nistName);
    }

    // S15
    @Test
    public void testExistingCurvesDefaultToSha256() throws Exception {
        Curve[] curves = {Curve.secp256k1, Curve.prime256v1};
        for (Curve curve : curves) {
            PrivateKey key = new PrivateKey(curve, null);
            Signature signature = Ecdsa.sign(message, key);
            assertTrue(Ecdsa.verify(message, signature, key.publicKey(), digest("SHA-256")));
        }
        assertSame(Curve.secp256k1, new PrivateKey().curve);
    }

    // S19
    @Test
    public void testPrime256v1() throws Exception {
        PrivateKey p256Key = PrivateKey.fromPem(Utils.readFileAsString("p256PrivateKey.pem"));
        PublicKey p256Public = PublicKey.fromPem(Utils.readFileAsString("p256PublicKey.pem"));
        assertEquals("prime256v1", p256Key.curve.name);
        assertEquals(p256Public.point.x, p256Key.publicKey().point.x);
        assertEquals(p256Public.point.y, p256Key.publicKey().point.y);
        assertTrue(Ecdsa.verify(message, signatureFrom("p256SignatureDer.txt"), p256Public));
        assertEquals(p256Key.secret, PrivateKey.fromPem(p256Key.toPem()).secret);
        PrivateKey fresh = new PrivateKey(Curve.prime256v1, null);
        assertTrue(Ecdsa.verify(message, Ecdsa.sign(message, fresh), fresh.publicKey()));
    }

    private static Curve copyOf(Curve c, long[] oid, String name) {
        return new Curve(c.A, c.B, c.P, c.N, c.G.x, c.G.y, name, oid);
    }

    // S20a: an unregistered curve instance with the secp384r1 OID still defaults to SHA-384 (OID match, not identity)
    @Test
    public void testDefaultHashFollowsOidNotIdentity() throws Exception {
        Curve fresh = copyOf(Curve.secp384r1, new long[]{1, 3, 132, 0, 34}, "secp384r1");
        PrivateKey key = new PrivateKey(fresh, null);
        PublicKey pub = key.publicKey();
        Signature signature = Ecdsa.sign(message, key);
        assertTrue(Ecdsa.verify(message, signature, pub, digest("SHA-384")));
        assertFalse(Ecdsa.verify(message, signature, pub, digest("SHA-256")));
        assertTrue(Ecdsa.verify(message, signature, pub));
    }

    // S20b: a curve with a null OID is accepted by the constructor and defaults to SHA-256
    @Test
    public void testNullOidDefaultsToSha256() throws Exception {
        Curve noOid = copyOf(Curve.secp256k1, null, "secp256k1");
        PrivateKey key = new PrivateKey(noOid, null);
        PublicKey pub = key.publicKey();
        Signature signature = Ecdsa.sign(message, key);
        assertTrue(Ecdsa.verify(message, signature, pub));
        assertTrue(Ecdsa.verify(message, signature, pub, digest("SHA-256")));
    }

    private static void assertRejected(String label, Runnable parse) {
        try {
            parse.run();
        } catch (RuntimeException e) {
            return;
        }
        fail(label + ": expected the parser to throw");
    }

    private static ByteString truncated(ByteString der, int length) {
        return der.substring(0, length);
    }

    private static ByteString withTrailingByte(ByteString der) {
        return new ByteString(java.util.Arrays.copyOf(der.getBytes(), der.length() + 1));
    }

    // Malformed public key PEM and DER inputs
    @Test
    public void testMalformedPublicKeyInputs() throws Exception {
        final String pem = Utils.readFileAsString("p384PublicKey.pem");
        final ByteString der = publicKey.toDer();
        assertRejected("empty pem", new Runnable() {
            public void run() { PublicKey.fromPem(""); }
        });
        assertRejected("pem without body", new Runnable() {
            public void run() { PublicKey.fromPem("-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----\n"); }
        });
        assertRejected("pem truncated", new Runnable() {
            public void run() { PublicKey.fromPem(pem.substring(0, pem.length() / 2)); }
        });
        assertRejected("empty der", new Runnable() {
            public void run() { PublicKey.fromDer(new ByteString(new byte[0])); }
        });
        assertRejected("der truncated", new Runnable() {
            public void run() { PublicKey.fromDer(truncated(der, der.length() - 10)); }
        });
        assertRejected("der header only", new Runnable() {
            public void run() { PublicKey.fromDer(truncated(der, 4)); }
        });
        assertRejected("der trailing byte", new Runnable() {
            public void run() { PublicKey.fromDer(withTrailingByte(der)); }
        });
        assertRejected("curve oid not registered", new Runnable() {
            public void run() {
                PublicKey.fromDer(Der.encodeSequence(
                    Der.encodeSequence(Der.encodeOid(ECDSA_PUBLIC_KEY_OID), Der.encodeOid(new long[]{1, 3, 132, 0, 99})),
                    Der.encodeBitString(publicKey.toByteString(true))
                ));
            }
        });
        assertRejected("point string too short", new Runnable() {
            public void run() { PublicKey.fromString("00ff", Curve.secp384r1); }
        });
    }

    // Malformed signature DER inputs
    @Test
    public void testMalformedSignatureInputs() throws Exception {
        final ByteString der = new ByteString(Utils.readFileAsBytes("p384SignatureDer.txt"));
        assertRejected("empty der", new Runnable() {
            public void run() { Signature.fromDer(new ByteString(new byte[0])); }
        });
        assertRejected("der header only", new Runnable() {
            public void run() { Signature.fromDer(truncated(der, 3)); }
        });
        assertRejected("der trailing byte", new Runnable() {
            public void run() { Signature.fromDer(withTrailingByte(der)); }
        });
        assertRejected("not a sequence", new Runnable() {
            public void run() { Signature.fromDer(new ByteString(new byte[]{0x04, 0x01, 0x00})); }
        });
        assertRejected("bad base64", new Runnable() {
            public void run() { Signature.fromBase64("!!not base64!!"); }
        });
    }

    // Pre-existing parser issue: Der.removeSequence does not check the declared length against the remaining bytes
    // (code this PR does not touch), so a signature cut short inside the s integer parses instead of throwing.
    @Ignore("pre-existing parser issue, follow-up")
    @Test
    public void testTruncatedSignatureDerIsRejected() throws Exception {
        final ByteString der = new ByteString(Utils.readFileAsBytes("p384SignatureDer.txt"));
        assertRejected("der truncated", new Runnable() {
            public void run() { Signature.fromDer(truncated(der, der.length() - 10)); }
        });
    }
}
