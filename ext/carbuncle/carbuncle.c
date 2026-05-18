#include "carbuncle.h"

VALUE rb_mCarbuncle;

RUBY_FUNC_EXPORTED void
Init_carbuncle(void)
{
  rb_mCarbuncle = rb_define_module("Carbuncle");
}
