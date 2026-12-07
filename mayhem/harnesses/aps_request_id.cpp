// Stand-in for deconz-lib's APS_NextApsRequestId() (aps_controller.cpp). aps.cpp, which the ZCL
// decoder links against, references it from the ApsDataRequest constructor; the real definition
// lives in the APS controller that drives the radio and belongs to the closed deCONZ host app's
// runtime (serial port, node cache), so it is not linked. It is never reached by the ZCL decode path.
#include <stdint.h>
#include "deconz/aps.h"

uint8_t APS_NextApsRequestId()
{
    static uint8_t id;
    return ++id;
}
