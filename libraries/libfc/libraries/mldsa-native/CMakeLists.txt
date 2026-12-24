# ML-DSA-44 and ML-DSA-87 (FIPS 204) from mldsa-native (https://github.com/pq-code-package/mldsa-native; SPDX
# Apache-2.0 OR ISC OR MIT), the copy shipped in liboqs 0.17.0 (src/sig/ml_dsa/mldsa-native_ml-dsa-44_x86_64/mldsa,
# release tarball sha256 1f80061524a1db057e18197492cb5dc7aeea6210d24050fb314e2c94c22e11e7), copied unmodified.
# The same source serves every parameter set; MLD_CONFIG_PARAMETER_SET picks one at compile time.
# fc's own files are in glue/. Each parameter set is built twice: portable C, and on x86-64 with the AVX2 backend;
# fc picks one at run time. See docs/pq_keys.md.
set(_mld_src ${CMAKE_CURRENT_SOURCE_DIR}/mldsa/src)
set(_mld_c ct.c debug.c packing.c poly.c poly_kl.c polyvec.c polyvec_lazy.c sign.c)
list(TRANSFORM _mld_c PREPEND ${_mld_src}/)

add_library(mldsa_native STATIC glue/fc_mldsa_glue.c)
target_include_directories(mldsa_native PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/glue)
target_include_directories(mldsa_native PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../c-fn-dsa)
target_link_libraries(mldsa_native PRIVATE boringssl fndsa)
set_target_properties(mldsa_native PROPERTIES C_STANDARD 11 POSITION_INDEPENDENT_CODE ON)

if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
   set(_mld_have_avx2 ON)
   file(GLOB _mld_avx2_c ${_mld_src}/native/x86_64/src/*.c)
   file(GLOB _mld_avx2_s ${_mld_src}/native/x86_64/src/*.S)
   set_source_files_properties(${_mld_avx2_s} PROPERTIES LANGUAGE C)
   target_compile_definitions(mldsa_native PUBLIC FC_MLDSA_HAVE_AVX2)
endif()

foreach(_set 44 87)
   add_library(mldsa${_set}_c OBJECT ${_mld_c})
   target_compile_definitions(mldsa${_set}_c PRIVATE "MLD_CONFIG_FILE=\"fc_mldsa_config.h\"" MLD_CONFIG_PARAMETER_SET=${_set}
                              MLD_CONFIG_NAMESPACE_PREFIX=FC_MLDSA${_set}_C)
   target_include_directories(mldsa${_set}_c PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/glue ${_mld_src})
   set_target_properties(mldsa${_set}_c PROPERTIES C_STANDARD 99 POSITION_INDEPENDENT_CODE ON)
   target_sources(mldsa_native PRIVATE $<TARGET_OBJECTS:mldsa${_set}_c>)

   if(_mld_have_avx2)
      add_library(mldsa${_set}_avx2 OBJECT ${_mld_c} ${_mld_avx2_c} ${_mld_avx2_s})
      target_compile_definitions(mldsa${_set}_avx2 PRIVATE "MLD_CONFIG_FILE=\"fc_mldsa_config.h\"" MLD_CONFIG_PARAMETER_SET=${_set}
                                 MLD_CONFIG_NAMESPACE_PREFIX=FC_MLDSA${_set}_AVX2 FC_MLDSA_AVX2)
      target_include_directories(mldsa${_set}_avx2 PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/glue ${_mld_src})
      target_compile_options(mldsa${_set}_avx2 PRIVATE -mavx2 -mbmi2 -mpopcnt)
      set_target_properties(mldsa${_set}_avx2 PROPERTIES C_STANDARD 99 POSITION_INDEPENDENT_CODE ON)
      target_sources(mldsa_native PRIVATE $<TARGET_OBJECTS:mldsa${_set}_avx2>)
   endif()
endforeach()
