"""Small targeted change; retain the installed policy generator and pacing code."""
from pathlib import Path
import sys

BEFORE = '''            if tasks[0] not in done:
                await tasks[0]'''
AFTER = '''            if tasks[0] not in done:
                await tasks[0]
            elif tasks[0].result() is True and tasks[1] not in done:
                # Downstream FIN is not a request to discard upstream data.
                writer.write_eof()
                previous = progress[0]
                while not self.blocked and not (self.quota and self.used >= self.quota):
                    finished, _ = await asyncio.wait([tasks[1]], timeout=120)
                    if finished:
                        tasks[1].result()
                        break
                    if progress[0] == previous:
                        break
                    previous = progress[0]'''


def patch(source):
    start=source.index('    async def download(self, reader, writer):')
    end=source.index('\nasync def serve(',start)
    part=source[start:end]
    if AFTER in part:
        return source
    for old,new in [
        ('            if not chunk:\n                return\n','            if not chunk:\n                return True  # Clean EOF only, never on a policy cutoff.\n'),
        ('            tasks = [\n','            progress = [0]\n            tasks = [\n'),
        ('self.upload(reader, remote_writer)', 'self.upload(reader, remote_writer, progress)'),
        (BEFORE,AFTER),
        ('async def upload(self, reader, writer):','async def upload(self, reader, writer, progress):'),
        ('            self.uploaded += len(chunk)','            self.uploaded += len(chunk)\n            progress[0] += len(chunk)')]:
        if part.count(old)!=1:
            raise ValueError('Unexpected meter layout. No changes written.')
        part=part.replace(old,new)
    result=source[:start]+part+source[end:]
    compile(result,'lastos-limits','exec')
    return result


if __name__=='__main__':
    source=Path(sys.argv[1]).read_text()
    result=patch(source)
    if result==source:
        print('DUPLEX_ALREADY_PATCHED')
        sys.exit(0)
    Path(sys.argv[2]).write_text(result)
