/* Memory of the emulated board; FLASH and RAM are given by run.py. */
MEMORY {
  FLASH (rx) : ORIGIN = FLASH_ORIGIN, LENGTH = 1024K
  RAM (rwx)  : ORIGIN = RAM_ORIGIN, LENGTH = RAM_KB * 1024
}
SECTIONS {
  .text : { KEEP(*(.reset)) *(.text .text.* .init .fini .rodata* .srodata* .ARM.extab* .ARM.exidx*) } > FLASH
  .data : ALIGN(8) { __data_start__ = .; *(.data* .sdata*) . = ALIGN(8); __data_end__ = .; } > RAM AT > FLASH
  __data_load__ = LOADADDR(.data);
  .bss (NOLOAD) : ALIGN(8) { __bss_start__ = .; *(.bss* .sbss* COMMON) . = ALIGN(8); __bss_end__ = .; } > RAM
  __heap_base = ALIGN(16);
  __heap_top = __heap_base + HEAP_KB * 1024;
  __heap_start = __heap_base; __heap_end = __heap_top; end = __heap_base;
  __stack_bottom = __heap_top;
  __stack_top = ORIGIN(RAM) + LENGTH(RAM);
  /DISCARD/ : { *(.eh_frame*) *(.note*) *(.comment) }
}
