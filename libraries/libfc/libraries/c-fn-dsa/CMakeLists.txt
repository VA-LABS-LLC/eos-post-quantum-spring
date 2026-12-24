# FN-DSA (Falcon) from https://github.com/pornin/c-fn-dsa, commit 1b858880dcac091b5e5f84f0e4d8617c35ba1392
# (2026-09-21), Unlicense. Copied unmodified; only the files needed for key generation, signing and
# verification, plus the upstream self test. PRE-STANDARD: FIPS 206 has no public draft yet and the author
# states that keys and signatures from this code may not be accepted by later versions. See docs/pq_keys.md.
add_library(fndsa STATIC
   codec.c mq.c sha3.c sysrng.c util.c
   kgen.c kgen_fxp.c kgen_gauss.c kgen_mp31.c kgen_ntru.c kgen_poly.c kgen_zint31.c
   sign.c sign_core.c sign_fpoly.c sign_fpr.c sign_sampler.c
   vrfy.c)
target_include_directories(fndsa PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
set_target_properties(fndsa PROPERTIES C_STANDARD 99 POSITION_INDEPENDENT_CODE ON)

# upstream self test (KATs for key generation, signing and verification); not part of the default build
add_executable(test_fndsa EXCLUDE_FROM_ALL test_fndsa.c)
target_link_libraries(test_fndsa fndsa)
