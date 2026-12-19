import { Controller, Get, Param } from '@nestjs/common';
import { ApiTags } from '@nestjs/swagger';
import { join } from 'node:path';
import { UsersService } from './users.service';

const uploads = join(process.env.PWD ?? process.cwd(), 'uploads');

@ApiTags('Users')
@Controller({
  path: 'users',
  version: '1',
})
export class UsersController {
  constructor(private readonly users: UsersService) {}

  @Get(':id/avatar')
  avatar(@Param('id') id: string) {
    return join(uploads, id);
  }
}
