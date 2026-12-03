package sbom

import (
	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/spdx/tools-golang/spdx/v2/common"
)

// Deprecated: HashAlgorithmFromCycloneDX is deprecated and will
// be removed in an upcoming version, Please use HashAlgorithmFromCDX.
// HashAlgorithmFromCycloneDX converts a CycloneDX hash algorithm to its corresponding Hash Algorithm.
func HashAlgorithmFromCycloneDX(cdxAlgo cdx.HashAlgorithm) HashAlgorithm {
	switch cdxAlgo {
	case cdx.HashAlgoMD5:
		return HashAlgorithm_MD5
	case cdx.HashAlgoSHA1:
		return HashAlgorithm_SHA1
	case cdx.HashAlgoSHA256:
		return HashAlgorithm_SHA256
	case cdx.HashAlgoSHA384:
		return HashAlgorithm_SHA384
	case cdx.HashAlgoSHA512:
		return HashAlgorithm_SHA512
	case cdx.HashAlgoSHA3_256:
		return HashAlgorithm_SHA3_256
	case cdx.HashAlgoSHA3_384:
		return HashAlgorithm_SHA3_384
	case cdx.HashAlgoSHA3_512:
		return HashAlgorithm_SHA3_512
	case cdx.HashAlgoBlake2b_256:
		return HashAlgorithm_BLAKE2B_256
	case cdx.HashAlgoBlake2b_384:
		return HashAlgorithm_BLAKE2B_384
	case cdx.HashAlgoBlake2b_512:
		return HashAlgorithm_BLAKE2B_512
	case cdx.HashAlgoBlake3:
		return HashAlgorithm_BLAKE3
	case cdx.HashAlgoStreebog256:
		return HashAlgorithm_STREEBOG_256
	case cdx.HashAlgoStreebog512:
		return HashAlgorithm_STREEBOG_512
	default:
		return HashAlgorithm_UNKNOWN
	}
}

// ToSPDX2 converts the Hash Algorithm to its corresponding SPDX2 label.
// It maps the neutral Hash Algorithm to its SPDX representation.
func (ha HashAlgorithm) ToSPDX() common.ChecksumAlgorithm {
	switch ha {
	case HashAlgorithm_ADLER32:
		return common.ADLER32
	case HashAlgorithm_MD2:
		return common.MD2
	case HashAlgorithm_MD4:
		return common.MD4
	case HashAlgorithm_MD5:
		return common.MD5
	case HashAlgorithm_MD6:
		return common.MD6
	case HashAlgorithm_SHA1:
		return common.SHA1
	case HashAlgorithm_SHA224:
		return common.SHA224
	case HashAlgorithm_SHA256:
		return common.SHA256
	case HashAlgorithm_SHA384:
		return common.SHA384
	case HashAlgorithm_SHA512:
		return common.SHA512
	case HashAlgorithm_SHA3_256:
		return common.SHA3_256
	case HashAlgorithm_SHA3_384:
		return common.SHA3_384
	case HashAlgorithm_SHA3_512:
		return common.SHA3_512
	case HashAlgorithm_BLAKE2B_256:
		return common.BLAKE2b_256
	case HashAlgorithm_BLAKE2B_384:
		return common.BLAKE2b_384
	case HashAlgorithm_BLAKE2B_512:
		return common.BLAKE2b_512
	case HashAlgorithm_BLAKE3:
		return common.BLAKE3
	default:
		return common.ChecksumAlgorithm("")
	}
}

// HashAlgorithmFromSPDX converts a SPDX2 hash algorithm to its corresponding Hash Algorithm.
func HashAlgorithmFromSPDX(spdxAlgo common.ChecksumAlgorithm) HashAlgorithm {
	switch spdxAlgo {
	case common.ADLER32:
		return HashAlgorithm_ADLER32
	case common.MD2:
		return HashAlgorithm_MD2
	case common.MD4:
		return HashAlgorithm_MD4
	case common.MD5:
		return HashAlgorithm_MD5
	case common.MD6:
		return HashAlgorithm_MD6
	case common.SHA1:
		return HashAlgorithm_SHA1
	case common.SHA224:
		return HashAlgorithm_SHA224
	case common.SHA256:
		return HashAlgorithm_SHA256
	case common.SHA384:
		return HashAlgorithm_SHA384
	case common.SHA512:
		return HashAlgorithm_SHA512
	case common.SHA3_256:
		return HashAlgorithm_SHA3_256
	case common.SHA3_384:
		return HashAlgorithm_SHA3_384
	case common.SHA3_512:
		return HashAlgorithm_SHA3_512
	case common.BLAKE2b_256:
		return HashAlgorithm_BLAKE2B_256
	case common.BLAKE2b_384:
		return HashAlgorithm_BLAKE2B_384
	case common.BLAKE2b_512:
		return HashAlgorithm_BLAKE2B_512
	case common.BLAKE3:
		return HashAlgorithm_BLAKE3
	default:
		return HashAlgorithm_UNKNOWN
	}
}

// ToSPDX3 converts the Hash Algorithm to its corresponding SPDX3 label.
// It maps the neutral Hash Algorithm to its SPDX representation.
//
// Note: The SPDX-3.0 specification is subject to change, and the returned values
// are based on the vocabulary defined by SPDX-3.0 for HashAlgorithm:
// https://github.com/spdx/spdx-3-model/blob/main/model/Core/Vocabularies/HashAlgorithm.md
func (ha HashAlgorithm) ToSPDX3() string {
	switch ha {
	case HashAlgorithm_ADLER32:
		return "adler32"
	case HashAlgorithm_MD2:
		return "md2"
	case HashAlgorithm_MD4:
		return "md4"
	case HashAlgorithm_MD5:
		return "md5"
	case HashAlgorithm_MD6:
		return "md6"
	case HashAlgorithm_SHA1:
		return "sha1"
	case HashAlgorithm_SHA224:
		return "sha224"
	case HashAlgorithm_SHA256:
		return "sha256"
	case HashAlgorithm_SHA384:
		return "sha384"
	case HashAlgorithm_SHA512:
		return "sha512"
	case HashAlgorithm_SHA3_256:
		return "sha3_256"
	case HashAlgorithm_SHA3_384:
		return "sha3_384"
	case HashAlgorithm_SHA3_512:
		return "sha3_512"
	case HashAlgorithm_BLAKE2B_256:
		return "blake2b256"
	case HashAlgorithm_BLAKE2B_384:
		return "blake2b384"
	case HashAlgorithm_BLAKE2B_512:
		return "blake2b512"
	case HashAlgorithm_BLAKE3:
		return "blake3"
	default:
		return ""
	}
}

// HashAlgorithmFromSPDX3 returns the protobom algorithm an SPDX 3 algorithm
// name states. It is the inverse of [HashAlgorithm.ToSPDX3].
func HashAlgorithmFromSPDX3(spdxAlgo string) HashAlgorithm {
	switch spdxAlgo {
	case "adler32":
		return HashAlgorithm_ADLER32
	case "md2":
		return HashAlgorithm_MD2
	case "md4":
		return HashAlgorithm_MD4
	case "md5":
		return HashAlgorithm_MD5
	case "md6":
		return HashAlgorithm_MD6
	case "sha1":
		return HashAlgorithm_SHA1
	case "sha224":
		return HashAlgorithm_SHA224
	case "sha256":
		return HashAlgorithm_SHA256
	case "sha384":
		return HashAlgorithm_SHA384
	case "sha512":
		return HashAlgorithm_SHA512
	case "sha3_256":
		return HashAlgorithm_SHA3_256
	case "sha3_384":
		return HashAlgorithm_SHA3_384
	case "sha3_512":
		return HashAlgorithm_SHA3_512
	case "blake2b256":
		return HashAlgorithm_BLAKE2B_256
	case "blake2b384":
		return HashAlgorithm_BLAKE2B_384
	case "blake2b512":
		return HashAlgorithm_BLAKE2B_512
	case "blake3":
		return HashAlgorithm_BLAKE3
	default:
		// TODO(degradation): the SPDX 3 vocabulary also names
		// crystalsDilithium, crystalsKyber, falcon and sha3_224, which
		// protobom has no algorithm for.
		return HashAlgorithm_UNKNOWN
	}
}
