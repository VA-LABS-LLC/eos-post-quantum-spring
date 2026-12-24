# Candidate post-quantum signature schemes, for measurement only (feature PQ_CANDIDATES).
#  - MAYO-1 and MAYO-2: liboqs 0.17.0, built outside this tree as a
#    minimal static library (only these schemes) and given as FC_LIBOQS_PREFIX (lib/liboqs.a, include/oqs/).
#    Release tarball sha256 1f80061524a1db057e18197492cb5dc7aeea6210d24050fb314e2c94c22e11e7.
set(FC_LIBOQS_PREFIX "" CACHE PATH "liboqs 0.17.0 install prefix (minimal build) for the candidate schemes")
if(NOT FC_LIBOQS_PREFIX)
   message(FATAL_ERROR "pq-candidates needs -DFC_LIBOQS_PREFIX=<liboqs install prefix>")
endif()
add_library(oqs_min STATIC IMPORTED GLOBAL)
set_target_properties(oqs_min PROPERTIES IMPORTED_LOCATION ${FC_LIBOQS_PREFIX}/lib/liboqs.a
                                         INTERFACE_INCLUDE_DIRECTORIES ${FC_LIBOQS_PREFIX}/include)

add_library(pq_candidates INTERFACE)
target_link_libraries(pq_candidates INTERFACE oqs_min)
