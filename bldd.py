import os
import sys
import argparse
from collections import defaultdict
from elftools.elf.elffile import ELFFile
from elftools.common.exceptions import ELFError

# архитектуры по полю e_machine
ARCH_MAP = {
    'EM_386': 'x86',
    'EM_X86_64': 'x86_64',
    'EM_ARM': 'armv7',
    'EM_AARCH64': 'aarch64'
}

# флаг PIE из DT_FLAGS_1
DF_1_PIE = 0x08000000

def is_executable(elffile):
    # обычный исполняемый файл
    if elffile.header['e_type'] == 'ET_EXEC':
        return True
    # .o, core и остальное не подходит
    if elffile.header['e_type'] != 'ET_DYN':
        return False

    # ET_DYN бывает и у программ (PIE) и у .so
    # у программ компоновщик ставит флаг PIE в DT_FLAGS_1
    for segment in elffile.iter_segments():
        if segment.header['p_type'] == 'PT_DYNAMIC':
            for tag in segment.iter_tags():
                if tag.entry.d_tag == 'DT_FLAGS_1' and tag.entry.d_val & DF_1_PIE:
                    return True
    return False

def analyze_elf(file_path):
    # читаем elf, берем архитектуру и библиотеки из DT_NEEDED
    needed_libs = []
    arch = "Unknown"
    try:
        with open(file_path, 'rb') as f:
            elffile = ELFFile(f)
            # .so пропускаем, нужны только исполняемые
            if not is_executable(elffile):
                return None, None

            elf_arch = elffile.header['e_machine']
            arch = ARCH_MAP.get(elf_arch, elf_arch)

            for section in elffile.iter_sections():
                if section.name == '.dynamic':
                    for tag in section.iter_tags():
                        if tag.entry.d_tag == 'DT_NEEDED':
                            val = tag.needed
                            if not isinstance(val, str):
                                val = val.decode('utf-8', errors='ignore')
                            needed_libs.append(val)
    except (ELFError, IOError, KeyError, AttributeError):
        return None, None
    return arch, needed_libs

def scan_directory(search_dir, target_archs, target_libs):
    # обходим папку, собираем arch -> lib -> список файлов
    arch_to_libs = defaultdict(lambda: defaultdict(list))

    for root, _, files in os.walk(search_dir):
        for file in files:
            full_path = os.path.join(root, file)
            if os.path.islink(full_path):
                continue
            # сокеты, пайпы и устройства не открываем
            if not os.path.isfile(full_path):
                continue

            arch, libs = analyze_elf(full_path)
            if arch and libs:
                # если задан --arch, пропускаем лишние
                if target_archs and arch not in target_archs:
                    continue
                for lib in libs:
                    # если задан --lib, берем только указанные библиотеки
                    if target_libs and lib not in target_libs:
                        continue
                    arch_to_libs[arch][lib].append(full_path)
    return arch_to_libs

def generate_report(data, search_dir, output_path):
    # пишем отчет в файл
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(f"Report on dynamic used libraries by ELF executables on {search_dir}\n\n")

        # по каждой архитектуре
        for arch in sorted(data.keys()):
            f.write(f"---------- {arch} ----------\n")

            # сортируем либы по количеству файлов, от большего к меньшему
            sorted_libs = sorted(
                data[arch].items(),
                key=lambda x: len(x[1]),
                reverse=True
            )

            for lib, paths in sorted_libs:
                f.write(f"{lib} ({len(paths)} execs)\n")
                for path in sorted(paths):
                    f.write(f"        -> {path}\n")
            f.write("\n")

def main():
    parser = argparse.ArgumentParser(
        description="bldd (обратный ldd), поиск исполняемых файлов, использующих общие библиотеки.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Примеры использования:
  python3 bldd.py -d /bin -o report.txt
  python3 bldd.py --dir /bin --arch x86_64 aarch64 --output report.txt
  python3 bldd.py -d /usr/bin -l libz.so.1 libm.so.6 -o report.txt
        """
    )
    parser.add_argument('-d', '--dir', required=True, metavar="ДИРЕКТОРИЯ", 
                        help="Директория для сканирования (например, /bin)")
    parser.add_argument('-o', '--output', default="bldd_report.txt", metavar="ФАЙЛ",
                        help="Путь для сохранения отчета (по умолчанию: bldd_report.txt)")
    parser.add_argument('-a', '--arch', nargs='+', choices=['x86', 'x86_64', 'armv7', 'aarch64'],
                        metavar="АРХИТЕКТУРА",
                        help="Фильтр по архитектурам: x86, x86_64, armv7, aarch64 (можно несколько через пробел)")
    parser.add_argument('-l', '--lib', nargs='+', metavar="БИБЛИОТЕКА",
                        help="Искать только указанные библиотеки, имя или путь (например, libc.so.6)")

    # если запустили без аргументов
    if len(sys.argv) == 1:
        print("[!] Ошибка: Не указаны обязательные параметры.\n", file=sys.stderr)
        parser.print_help()
        sys.exit(1)

    args = parser.parse_args()

    if not os.path.isdir(args.dir):
        print(f"[!] Ошибка: директория не найдена: {args.dir}", file=sys.stderr)
        sys.exit(1)

    # в DT_NEEDED лежит только имя, поэтому путь отбрасываем
    target_libs = []
    if args.lib:
        for lib in args.lib:
            target_libs.append(os.path.basename(lib))

    print(f"[*] Сканирование директории: {args.dir}")
    result_data = scan_directory(args.dir, args.arch, target_libs)

    print(f"[*] Генерация отчета в: {args.output}")
    generate_report(result_data, args.dir, args.output)
    print("[+] Готово!")

if __name__ == '__main__':
    main()

