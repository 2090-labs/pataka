#include <Hypervisor/Hypervisor.h>
#include <string.h>

hv_return_t pataka_get_simd(hv_vcpu_t vcpu, uint32_t reg, uint8_t out[16]) {
    hv_simd_fp_uchar16_t v;
    hv_return_t r = hv_vcpu_get_simd_fp_reg(vcpu, (hv_simd_fp_reg_t)reg, &v);
    if (r == HV_SUCCESS) {
        memcpy(out, &v, 16);
    }
    return r;
}

hv_return_t pataka_set_simd(hv_vcpu_t vcpu, uint32_t reg, const uint8_t in[16]) {
    hv_simd_fp_uchar16_t v;
    memcpy(&v, in, 16);
    return hv_vcpu_set_simd_fp_reg(vcpu, (hv_simd_fp_reg_t)reg, v);
}
